"""One order register; wait for both observed queues before either worker starts."""
from contextlib import ExitStack
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from channel110 import (p, b, pack, parse, require, STEP, sha, sha256, METHODS, HERE, now,
                        Channel, Request, Receipt, header, process, compact, send, commands, PINS)
from orders110 import pin, assignment, Order
from phase_order_match import consistent

FILES=PINS+('BARRIER110.md','barrier110.py','orders110.py','orders110_result.json',
            '../../experiments/article2-attack-state-lab-v02/phase_order_match.py')


class Pair:
    def __init__(self,n,workers):
        self.n=n
        self.workers=workers
        self.channels=[Channel(header(n),t,1,True) for t in p.LANES]
        self.scope=p.Ingress(n,'split')
        self.proof=sha256()
        self.stamps=[]
        self.completed=[]
        self.ignored=self.mirror_ignored=0

    def read(self,tick,items,zero,orders):
        calls,claims=commands(items,'upstream')
        order=(0,1) if (tick+self.n)%2==0 else (1,0)
        registered=[]
        resp={}
        records=[None,None]
        for j in order:
            send(self.workers[j],[self.n,tick,calls[j]])
        for j in order:
            a,op=parse(self.workers[j].stdout.readline())
            require(a==tick and [r[3] for r in op]==calls[j],'opening IDs')
            received=now()
            for row in op:
                r=Request(*row)
                require(self.channels[j].register(r,received),'registration')
                registered.append((p.LANES[j],r))
            records[j]=[received-zero,op]
        roster=dict.fromkeys(p.LANES,1)
        matched=consistent(header(self.n),roster,tick,orders,registered)
        decision=now()
        self.completed.append(decision-zero)
        for j in order:
            send(self.workers[j],[self.n,tick,len(calls[j])])
        for j in order:
            a,done=parse(self.workers[j].stdout.readline())
            arrival=now()
            require(a==tick and len(done)==len(calls[j]),'read count')
            received,op=records[j]
            cut=now()
            while cut<=arrival:
                cut=now()
            timing=[]
            for key,req,(copy,start,end,count) in zip(calls[j],op,done,strict=True):
                result=Receipt(Request(*copy),start,end,count)
                route=self.channels[j].resolve(key,result,arrival,cut,128,unique=key not in resp)
                require(start>decision and route.task==p.LANES[j] and req==copy,'read observation')
                resp[key]=j
                timing.append([req[5]-zero,start-zero,end-zero])
            self.proof.update(pack([tick,j,op,done]))
            records[j]=[received,arrival-zero,timing]
        self.stamps.append([zero,*records])
        require(len(resp)==len(items),'coverage')
        # Diagnostic only, uses the same potentially erroneous claims as dispatch.
        duplicated=[Order(header(self.n),p.LANES[j],1,tick,key) for key,j in claims.items()]
        mirror=consistent(header(self.n),roster,tick,duplicated,registered)
        self.mirror_ignored+=len(items)-len(mirror)
        self.ignored+=len(items)-len(matched)
        return self.scope.intake(tick,[(key,resp[key],False,e,obj) for key,_,_,e,obj in items
                                       if key in matched])


def measure(folder,dest):
    require(not dest.exists(),'target')
    pins=parse((HERE/'orders110_result.json').read_bytes())
    controls={m:b.receiver(m) for m in METHODS}
    trace=[]
    with ExitStack() as stack:
        workers=[stack.enter_context(process('worker110.py',t,'1')) for t in p.LANES]
        for child,t in zip(workers,p.LANES):
            require(parse(child.stdout.readline())==[t,True],'executor')
        worker=stack.enter_context(process('live107.py'))
        require(parse(worker.stdout.readline())=='ready','estimator')
        for n,pair in p.groups(folder):
            ledger=assignment(n,pair)
            require(pin(ledger)==pins[n],'changed order')
            batches=p.prepare(n,pair)
            bridge=Pair(n,workers)
            inputs=sha256()
            answers=[{m:[None]*len(batches) for m in METHODS} for _ in p.LANES]
            free=0
            ticks=[]
            for i,items in enumerate(batches):
                tick=i+4
                begin=now()
                bodies=bridge.read(tick,items,begin,ledger[i])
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
            checks=[{m:p.digest(bits[m]) for m in METHODS} for bits in answers]
            trace.append([n,bridge.ignored,inputs.hexdigest(),checks,p.encode(ticks),
                          bridge.proof.hexdigest(),compact(bridge.stamps),
                          bridge.mirror_ignored,p.encode(bridge.completed)])
            if len(trace)%27==0:
                print(len(trace),flush=True)
    require(len(trace)==len(pins)==108,'pairs')
    with dest.open('xb') as f:
        f.write(pack(dict(mode='barrier',files={k:sha(HERE/k) for k in FILES},runs=trace)))


if __name__=='__main__':
    measure(Path(sys.argv[1]),HERE/'barrier110_trace.json')
