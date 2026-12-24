"""Passive measurements over pairs of recorded *streams*, never new incidents."""
from collections import Counter
import base64
from hashlib import sha256
from pathlib import Path
import random
import subprocess
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure107 as b
from measure107 import pack, parse, require, HERE, sha, STEP, DENSE
from phase_attribution import Attribution, Stamp
from phase_replay.order_delivery import sanitize
from ownership108 import runs

FILES = b.FILES + ('PARALLEL109.md','parallel109.py','ownership108.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_attribution.py')
MODES = ('split','pool','conflict','shared')
METHODS = ('agree','repeated','confirm')
LANES = ('task00000000','task00000001')
COMMON = 'task00000002'


def groups(folder):
    records = runs(folder,'r06')
    rng = random.Random(1092026)
    count = 0
    for p in sorted({r['profile'] for r in records}):
        rows = [r for r in records if r['profile']==p]
        require(len(rows)==72 and all(all(r['source_status'][k]=='available' for k in b.SOURCES)
                                      for r in rows),'roster')
        rng.shuffle(rows)
        for i in range(0,len(rows),2):
            yield count,rows[i:i+2]
            count += 1
    require(count==108,'pairs')


def prepare(n,rows):
    """Only anonymous features and within-pair equivalence keys leave this step."""
    events = []
    for side,r in enumerate(rows):
        for e in r['events']:
            if e['received_s']>=24:
                continue
            obj = (e['target'],e['path']) if e['source']=='http' else None
            events.append((side,sanitize(e),obj))
    events.sort(key=lambda x:x[1]['received_s'])
    noise = random.Random(1093000+n)
    slices = [[] for _ in DENSE]
    k = 0
    for i,(side,e,obj) in enumerate(events):
        t = e['received_s']
        while t>=(k+4)/20:
            k+=1
        require(t<DENSE[k] and (k==0 or t>=DENSE[k-1]),'cut rounding')
        slices[k].append((str(i),side,noise.random()<.1,e,obj))
    return slices


class Ingress:
    def __init__(self,n,mode):
        require(mode in MODES,'mode')
        self.name = f's{n:011d}'
        self.mode = mode
        self.lanes = (COMMON,) if mode=='pool' else LANES
        self.scope = Attribution(self.name,LANES)
        self.refs = {a:({}, {}) for a in self.lanes}
        self.counts = Counter()

    def intake(self,tick,items):
        batch = {a:[] for a in self.lanes}
        for call,side,error,e,obj in items:
            self.counts['seen']+=1
            self.counts['draws']+=error
            if self.mode=='pool':
                target = COMMON
            else:
                # A manufactured correlation key per observation, NOT a measured
                # client start, external task label or physical early signal.
                wrong = error and self.mode in ('conflict','shared')
                left = LANES[1-side if wrong else side]
                right = LANES[1-side if wrong and self.mode=='shared' else side]
                start = int(e['occurred_s']*1e9)
                received = int(e['received_s']*1e9)
                admission = Stamp(self.name,left,call,0)
                execution = Stamp(self.name,right,call,received)
                match = self.scope.assign(call,start,tick*STEP,admission,execution)
                if match.task is None:
                    require(match.reason=='conflict','unexpected mismatch')
                    self.counts['omitted']+=1
                    continue
                target = match.task
                self.counts['changed']+=target!=LANES[side]
            data = e.copy()
            if obj is not None:
                svc,res = self.refs[target]
                data['local_ref'] = [svc.setdefault(obj[0],len(svc)),res.setdefault(obj,len(res))]
            batch[target].append(data)
        return [dict(session=self.name,task=t,tick=tick,final=tick==480,
                     sources=b.SOURCES,events=batch[t]) for t in self.lanes]


def digest(bits):
    require(all(v is not None for v in bits),'incomplete')
    return sha256(pack(bits)).hexdigest()


def encode(x):
    return base64.b64encode(zlib.compress(pack(x),9)).decode('ascii')


def decode(x):
    return parse(zlib.decompress(base64.b64decode(x,validate=True)))


def measure(folder,mode,dest):
    require(mode in MODES and not dest.exists(),'invalid target')
    controls={m:b.receiver(m) for m in METHODS}
    trace=[]
    cmd=[sys.executable,'-I','-B',str(HERE/'live107.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline())=='ready','worker not ready')
            for n,pair in groups(folder):
                packets=prepare(n,pair)
                worker=Ingress(n,mode)
                inputs=sha256()
                answers=[{m:[None]*len(DENSE) for m in METHODS} for _ in worker.lanes]
                free=0
                ticks=[]
                for i,items in enumerate(packets):
                    tick=i+4
                    begin=time.perf_counter_ns()
                    bodies=worker.intake(tick,items)
                    data=[pack(row) for row in bodies]
                    for line in data:
                        inputs.update(line)
                    p.stdin.write(b''.join(data))
                    p.stdin.flush()
                    msgs=[parse(p.stdout.readline()) for _ in data]
                    parsed=time.perf_counter_ns()-begin
                    base=max(free,tick*STEP)
                    for row,msg,bits in zip(bodies,msgs,answers,strict=True):
                        header={k:row[k] for k in ('session','task','tick','final')}
                        require(all(msg[k]==v for k,v in header.items())
                                and set(msg['responses'])==set(b.RULES),'scope')
                        b.check_scores(msg['scores'])
                        for m,target in controls.items():
                            replies=msg['responses'][m]
                            target.receive(dict(header,mode=m,source=msg['source'],responses=replies),
                                           base+parsed)
                            for start,q,_ in replies:
                                require(bits[m][start-4] is None,'duplicate response')
                                bits[m][start-4]=[i,q]
                    total=time.perf_counter_ns()-begin
                    require(0<parsed<=total,'timer')
                    free=base+total
                    ticks.append([parsed,total,*[v['scores'] for v in msgs]])
                pins=[{m:digest(bits[m]) for m in METHODS} for bits in answers]
                trace.append([n,dict(worker.counts),inputs.hexdigest(),pins,encode(ticks)])
                if len(trace)%18==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0 and len(trace)==108,'worker failure')
    value=dict(mode=mode,files={k:sha(HERE/k) for k in FILES},runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with dest.open('xb') as f:
        f.write(pack(value))


if __name__=='__main__':
    folder,mode=sys.argv[1:]
    measure(Path(folder),mode,HERE/(mode+'109_trace.json'))
