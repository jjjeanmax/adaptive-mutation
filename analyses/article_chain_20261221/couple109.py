"""Additional passive cross-check. The two measured sources share the same wrong key."""
from pathlib import Path
from hashlib import sha256
import sys
import subprocess
import random
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import parallel109 as p
from parallel109 import require, METHODS, pack, parse, STEP, HERE, sha, b
from phase_consistency import excluded, links

OPTIONS=('unchanged','checked','correlated')
PINS=p.FILES+('COUPLE109.md','couple109.py',
              '../../experiments/article2-attack-state-lab-v02/phase_consistency.py')


def signals(items):
    return [(owner,int(e['received_s']*1e9),e) for _,owner,_,e,_ in items]


def packets(n,pair,mode):
    """Fault generator. Original owners and perturbations never enter the check."""
    require(mode in OPTIONS,'mode')
    all_events=[]
    for side,row in enumerate(pair):
        for raw in row['events']:
            if raw['received_s']<24:
                ref=(raw['target'],raw['path']) if raw['source']=='http' else None
                all_events.append((side,p.sanitize(raw),ref))
    all_events.sort(key=lambda z:z[1]['received_s'])
    noise=random.Random(1093000+n)
    partner={}
    if mode=='correlated':
        for side in range(2):
            keys=[i for i,(k,e,ref) in enumerate(all_events) if side==k]
            subset=[(i,side,None,all_events[i][1],None) for i in keys]
            for i,j in links(signals(subset)):
                partner[keys[j]]=keys[i]
    flips={}
    windows=[[] for _ in p.DENSE]
    for i,(owner,e,ref) in enumerate(all_events):
        flip=flips[partner[i]] if i in partner else noise.random()<.1
        flips[i]=flip and mode!='unchanged'
        stamp=int(e['received_s']*1e9)
        k=max(0,stamp//STEP-3)
        require(k<len(windows) and e['received_s']<(k+4)/20
                and (k==0 or e['received_s']>=(k+3)/20),'clock')
        windows[k].append((str(i),owner ^ int(flips[i]),False,e,ref))
    return windows, flips


class Checked:
    def __init__(self,n):
        self.route=p.Ingress(n,'split')
        self.skipped=set()

    def intake(self,tick,items):
        # No access to reference phases, noise positions or original lanes.
        omitted=excluded(signals(items))
        self.skipped.update(int(items[i][0]) for i in omitted)
        keep=[x for i,x in enumerate(items) if i not in omitted]
        return self.route.intake(tick,keep)

    def totals(self,flips):
        lost=sum(flips[i] for i in self.skipped)
        require(self.route.counts['seen']+len(self.skipped)==len(flips),'counts')
        return dict(seen=len(flips),moved=sum(flips.values()),lost_moved=lost,
                    lost_correct=len(self.skipped)-lost,kept_moved=sum(flips.values())-lost)


def measure(folder,mode,dest):
    require(mode in OPTIONS and not dest.exists(),'invalid target')
    controls={m:b.receiver(m) for m in METHODS}
    trace=[]
    cmd=[sys.executable,'-I','-B',str(HERE/'live107.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as worker:
        try:
            require(parse(worker.stdout.readline())=='ready','worker not ready')
            for n,pair in p.groups(folder):
                batch,flips=packets(n,pair,mode)
                router=Checked(n)
                inputs=sha256()
                answers=[{m:[None]*len(batch) for m in METHODS} for _ in p.LANES]
                free=0
                ticks=[]
                for i,items in enumerate(batch):
                    tick=i+4
                    begin=time.perf_counter_ns()
                    bodies=router.intake(tick,items)
                    data=b''.join(map(pack,bodies))
                    inputs.update(data)
                    worker.stdin.write(data)
                    worker.stdin.flush()
                    msgs=[parse(worker.stdout.readline()) for _ in p.LANES]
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
                pins=[{m:p.digest(bits[m]) for m in METHODS} for bits in answers]
                trace.append([n,router.totals(flips),inputs.hexdigest(),pins,p.encode(ticks)])
                if len(trace)%27==0:
                    print(mode,len(trace),flush=True)
        finally:
            worker.stdin.close()
        require(worker.wait(timeout=20)==0 and len(trace)==108,'worker failure')
    value=dict(mode=mode,files={k:sha(HERE/k) for k in PINS},runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with dest.open('xb') as f:
        f.write(pack(value))


if __name__=='__main__':
    folder,mode=sys.argv[1:]
    measure(Path(folder),mode,HERE/(mode+'109_trace.json'))
