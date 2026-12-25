"""Verify every prediction and paired control. Never pool repeated runs."""
from collections import Counter,defaultdict
from pathlib import Path
import random
import sys
import local139d as trial
import score139 as s
from score139 import p, read, HERE, check, digest, save, reference, m
from score139c import tally,clock_summary

PIN = 'e8c9e003cea90cb39717e2229d3f503ee4cfc4aa4728d9ac88075e8995b87e23'


def packets():
    check(digest(HERE/(trial.NAME+'.json'))==PIN)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED)
    for name,pin in data['files'].items():
        check(pin==digest((p.LAB if name.startswith('phase_') else HERE)/name))
    return data['runs']


def score(root):
    p.provenance(root)
    tape = s.tape()
    times = packets()
    rng = random.Random(trial.SEED)
    by_rep = {}
    seen = set()
    for rep in range(3):
        stats = defaultdict(Counter)
        costs = defaultdict(list)
        arrivals = Counter()
        for i,r in enumerate(m.source(root)):
            rows = m.incoming(r)
            ref = reference(r)
            key = f'{rep}/{i}'
            seen.add(key)
            records,updates = map(p.unpack,times[key])
            pred = s.decode(tape[f'r08b/clean/{i}'],0,len(rows))
            check(len(records)==len(pred)==len(ref)==len(rows))
            free = [0,0]
            j = 0
            rank = Counter()
            for (tick,g),cost in zip(p.groupby(rows,lambda row:row[0]),updates,strict=True):
                check(len(cost)==2 and all(type(v) is int and v>0 for v in cost))
                for _ in g:
                    order,control,before,after = records[j]
                    expected = [0,1,2]
                    rng.shuffle(expected)
                    check(expected==order and before[2]==after[2]==pred[j][1])
                    costs['control'].append(control)
                    costs['saved'].append(before[1]-after[1])
                    q = ref[j][3]
                    if not ref[j][5] and q==2:
                        rank[ref[j][7]]+=1
                    local = []
                    for z,(name,item) in enumerate((('prior',before),('fast',after))):
                        end,dt,mask = item
                        start = max(free[z],tick)
                        wait = start-tick
                        free[z] = start+end
                        costs[name+'_delivery'].append(dt)
                        costs[name+'_end'].append(end)
                        costs[name+'_delta'].append(end-control)
                        groups = [name,name+'/'+str(q)]
                        if not ref[j][5]:
                            groups.append(name+'/inner/'+str(q))
                            if q==2 and rank[ref[j][7]]<=4:
                                groups.append(name+'/early2')
                        for group in groups:
                            tally(stats[group],q,control,item,wait)
                        local.append(int(dt<min(control,250_000_000) and mask==1<<q))
                    arrivals[str(local[0])+str(local[1])] += 1
                    j += 1
                rng.getrandbits(1)
                for k,name in enumerate(('prior','fast')):
                    free[k] += cost[k]
                    costs[name+'_update'].append(cost[k])
            check(j==len(rows))
        check(stats['prior']['n']==stats['fast']['n']==sum(arrivals.values())==6088)
        by_rep[rep] = dict(counts=stats,ns={k:clock_summary(v) for k,v in costs.items()},comparison=arrivals)
    check(seen==set(times))
    return dict(pins=[PIN,digest(Path(__file__)),digest(HERE/'score139c.py')],repetitions=by_rep)


if __name__=='__main__':
    data = score(Path(sys.argv[1]))
    for k,d in data['repetitions'].items():
        print(k,d['counts']['prior'],d['counts']['fast'],d['comparison'])
        print({k:v['median_pair'] for k,v in d['ns'].items()})
    save('result139d',data,sys.argv[2:])
