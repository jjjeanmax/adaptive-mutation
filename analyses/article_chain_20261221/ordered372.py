"""Paired probability checks, preserving missing observations as a baseline."""
from bisect import bisect_right
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture372 import raw,view,confirmations,hazard,Frontier,commit,digest,require
from phase_request_ordered372 import Sequence,ordered_risk


def fit():
    cells = [[0,0] for _ in range(32)]
    for row in raw('r05'):
        t = [e['time_s'] for e in row['truth']]
        lanes = Sequence(),Sequence()
        for stamp,k,op,code in confirmations(*view(row)):
            depth = lanes[k].observe(op)
            if depth and stamp+.001<row['observation_end_s']:
                i = bisect_right(t,stamp+.001)-1
                require(i>=0)
                c = cells[min(depth,32)-1]
                c[1] += 1
                c[0] += int(k and row['truth'][i]['state']==2)
    return cells


def predict(events,table,old):
    levels = ordered_risk(table)
    lines = [(Frontier(),Frontier(),Sequence(),Sequence()) for _ in range(2)]
    count = [0,0]
    for t,k,op,code in events:
        a,b,c,d = lines[k]
        blind = count[k]%32<4
        count[k]+=1
        complete = hazard(old,a.depth)[0] if a.reply(op,code) else None
        loss = hazard(old,b.depth)[0] if b.reply(op,None if blind else code) else None
        full = c.observe(op)
        gap = d.observe(None if blind else op)
        if full is None:
            require(complete is None and loss is None and gap is None)
            continue
        direct = hazard(table,full)[0]
        ordered = levels[min(full,32)-1]
        hidden = levels[min(gap,32)-1] if gap else None
        yield (t,k,complete,loss,direct,ordered,hidden)


def collect(table,old):
    return [(digest(row['run_id']),list(predict(confirmations(*view(row)),table,old)))
            for row in raw('r06')]


def score(rows,prior):
    costs = defaultdict(Counter)
    intervals = defaultdict(lambda:defaultdict(Counter))
    support = defaultdict(Counter)
    for (key,obs),row in zip(rows,raw('r06'),strict=True):
        require(key==digest(row['run_id']))
        truth = row['truth']
        stamps = [r['time_s'] for r in truth]
        compare = defaultdict(float)
        for t,k,complete,loss,direct,ordered,hidden in obs:
            time = t+.001
            if time>=row['observation_end_s']:
                continue
            idx = bisect_right(stamps,time)-1
            require(idx>=0)
            y = int(k and truth[idx]['state']==2)
            for name,p in [('prior',prior),('complete',complete),('loss',loss),
                           ('direct',direct),('ordered',ordered),('hidden',hidden)]:
                q = p if p is not None else prior
                for pop in ['all']+(['common'] if loss is not None else []):
                    for profile in ('all',row['profile']):
                        key_ = f'{pop}/{profile}/{name}'
                        error = (q-y)**2
                        compare[key_] += error-(prior-y)**2
                        costs[key_].update(n=1,positive=y,absent=int(p is None),
                                           q2_supported=int(p is not None and y),
                                           sumsq=error,prediction=q)
                        intervals[key_][int(10*q)].update(sum_=q,count=1,actual=y)
        for key_,delta in compare.items():
            support[key_].update(improved=int(delta < -1e-12),worse=int(delta>1e-12),
                                 tied=int(abs(delta)<=1e-12))
    result = {}
    for key_,c in costs.items():
        bins = intervals[key_]
        result[key_] = dict(c,**support[key_],brier=c['sumsq']/c['n'],
            ece=sum(abs(b['sum_']-b['actual']) for b in bins.values())/c['n'],
            bins=bins)
    return result


if __name__=='__main__':
    base = json.loads((HERE/'seal372.json').read_bytes())['training']
    y,n = map(sum,zip(*base))
    prior = (y+1)/(n+2)
    table = fit()
    rows = collect(table,base)
    payload = dict(training=table,levels=list(ordered_risk(table)))
    if sys.argv[1:]==['--reproduce']:
        import subprocess
        seal = json.loads(subprocess.check_output(
            ['git','show','4b181bf1394292d58f5ff56879db4aef874eef8c:./seal372c.json'],cwd=HERE))
        require(seal==json.loads((HERE/'seal372c.json').read_bytes()))
        require(seal==dict(program='b22eddb664970fa030cb529984fe49b8b870ee17',
                           observations=digest(rows),blocks=len(rows),**payload))
        print('Matched committed training, levels and all forecast hashes.',flush=True)
    else:
        require(sys.argv[1:]==[])
        seal = commit(rows,payload,'seal372c.json')
    result = score(rows,prior)
    dest = HERE/'results372c.json'
    text = json.dumps(dict(seal=seal,values=result),indent=2,sort_keys=True)+'\n'
    if dest.exists():
        require(dest.read_text(encoding='utf8')==text)
    else:
        with dest.open('x',encoding='utf8',newline='\n') as f:
            f.write(text)
    print(result['all/all/ordered'])
