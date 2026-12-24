"""Paired offline replay, two real execution pipes plus the existing passive model."""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import time
import zlib
import base64

sys.path.insert(0,str(Path(__file__).resolve().parent))
import parallel109 as p
from parallel109 import HERE, METHODS, pack, parse, require, STEP, sha, b
from phase_channel import Channel, Request, Receipt

PINS=p.FILES+('CHANNEL110.md','channel110.py','worker110.py',
              '../../experiments/article2-attack-state-lab-v02/phase_channel.py')
MODES=('free','ack','upstream')
now=time.perf_counter_ns


@contextmanager
def process(name,*args):
    with subprocess.Popen([sys.executable,'-I','-B',str(HERE/name),*args],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as pipe:
        try:
            yield pipe
        finally:
            pipe.stdin.close()
            require(pipe.wait(timeout=20)==0,'child')


def send(child,value):
    child.stdin.write(pack(value))
    child.stdin.flush()


def header(n):
    return f's{n:011d}'


def commands(items,mode):
    requests=[[],[]]
    claims={}
    for key,source,flip,_,_ in items:
        require(key not in claims,'non-unique call')
        claims[key]=source^int(flip)
        lane=claims[key] if mode=='upstream' else source
        requests[lane].append(key)
    return requests,claims


class Observe:
    def __init__(self,n,mode,workers):
        require(mode in MODES,'mode')
        self.n=n
        self.mode=mode
        self.workers=workers
        self.channels=[Channel(header(n),t,1,mode!='free') for t in p.LANES]
        self.scope=p.Ingress(n,'split')
        self.conflicts=0
        self.proof=sha256()
        self.stamps=[]

    def read(self,tick,items,zero):
        calls,claims=commands(items,self.mode)
        order=(0,1) if (tick+self.n)%2==0 else (1,0)
        resp={}
        records=[None,None]
        for j in order:
            send(self.workers[j],[self.n,tick,calls[j]])
        for j in order:
            chan=self.channels[j]
            a,op=parse(self.workers[j].stdout.readline())
            require(a==tick and [r[3] for r in op]==calls[j],'opening IDs')
            received=now()
            for row in op:
                require(chan.register(Request(*row),received),'registration')
            records[j]=[received-zero,op]
            if self.mode!='free':
                send(self.workers[j],[self.n,tick,len(op)])
        for j in order:
            chan=self.channels[j]
            a,done=parse(self.workers[j].stdout.readline())
            arrival=now()
            require(a==tick and len(done)==len(calls[j]),'read count')
            received,op=records[j]
            cut=now()
            while cut <= arrival:
                cut=now()
            timing=[]
            for key,req,(copy,start,end,count) in zip(calls[j],op,done,strict=True):
                result=Receipt(Request(*copy),start,end,count)
                route=chan.resolve(key,result,arrival,cut,128,unique=key not in resp)
                require(route.task==p.LANES[j] and req==copy,'read observation')
                self.conflicts+=j!=claims[key]
                resp[key]=j
                timing.append([req[5]-zero,start-zero,end-zero])
            # All constant values and IDs are recoverable from the pinned input.
            self.proof.update(pack([tick,j,op,done]))
            records[j]=[received,arrival-zero,timing]
        self.stamps.append([zero,*records])
        require(len(resp)==len(items),'coverage')
        return self.scope.intake(tick,[(key,resp[key],False,e,obj) for key,_,_,e,obj in items])


def compact(rows):
    # Unsigned time differences for the measured part, without absolute wall time.
    out=bytearray()
    last=0
    def add(x):
        require(x>=0,'time order')
        while x>=128:
            out.append((x&127)|128)
            x>>=7
        out.append(x)
    for zero,*lanes in rows:
        add(zero-last)
        last=zero
        for received,arrival,times in lanes:
            add(received)
            add(arrival-received)
            add(len(times))
            for issued,start,end in times:
                add(issued)
                add(start-issued)
                add(end-start)
    return base64.b64encode(zlib.compress(out,6)).decode('ascii')


def measure(folder,mode,dest):
    require(mode in MODES and not dest.exists(),'target')
    controls={m:b.receiver(m) for m in METHODS}
    trace=[]
    with ExitStack() as stack:
        wait=int(mode!='free')
        workers=[stack.enter_context(process('worker110.py',t,str(wait))) for t in p.LANES]
        for child,t in zip(workers,p.LANES):
            require(parse(child.stdout.readline())==[t,bool(wait)],'executor')
        worker=stack.enter_context(process('live107.py'))
        require(parse(worker.stdout.readline())=='ready','estimator')
        for n,pair in p.groups(folder):
            batches=p.prepare(n,pair)
            bridge=Observe(n,mode,workers)
            inputs=sha256()
            answers=[{m:[None]*len(batches) for m in METHODS} for _ in p.LANES]
            free=0
            ticks=[]
            for i,items in enumerate(batches):
                tick=i+4
                begin=now()
                bodies=bridge.read(tick,items,begin)
                data=b''.join(map(pack,bodies))
                inputs.update(data)
                worker.stdin.write(data)
                worker.stdin.flush()
                msgs=[parse(worker.stdout.readline()) for _ in p.LANES]
                parsed=now()-begin
                base=max(free,tick*STEP)
                for row,msg,bits in zip(bodies,msgs,answers,strict=True):
                    scope={k:row[k] for k in ('session','task','tick','final')}
                    require(all(msg[k]==v for k,v in scope.items())
                            and set(msg['responses'])==set(b.RULES),'scope')
                    b.check_scores(msg['scores'])
                    for m,target in controls.items():
                        replies=msg['responses'][m]
                        target.receive(dict(scope,mode=m,source=msg['source'],responses=replies),
                                       base+parsed)
                        for start,q,_ in replies:
                            require(bits[m][start-4] is None,'duplicate response')
                            bits[m][start-4]=[i,q]
                total=now()-begin
                require(0<parsed<=total,'timer')
                free=base+total
                ticks.append([parsed,total,*[v['scores'] for v in msgs]])
            for channel in bridge.channels:
                require(not channel.open,'unclosed')
                channel.close()
            pins=[{m:p.digest(bits[m]) for m in METHODS} for bits in answers]
            trace.append([n,bridge.conflicts,inputs.hexdigest(),pins,p.encode(ticks),
                          bridge.proof.hexdigest(),compact(bridge.stamps)])
            if len(trace)%27==0:
                print(mode,len(trace),flush=True)
    require(len(trace)==108,'pairs')
    value=dict(mode=mode,files={k:sha(HERE/k) for k in PINS},runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with dest.open('xb') as f:
        f.write(pack(value))


if __name__=='__main__':
    folder,mode=sys.argv[1:]
    measure(Path(folder),mode,HERE/(mode+'110_trace.json'))
