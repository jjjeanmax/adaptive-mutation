"""Paired timing, same-tick order, background utilization and omission checks."""
from collections import Counter, defaultdict
from pathlib import Path
import random
import sys
import local139c as trial
import score139 as s
from score139 import p, read, HERE, check, digest, save, ALL, reference, m
from phase_request_history import Query, Completion, LIMIT
from phase_request_precompute import Prepared
from score130 import clock_summary

PIN = '72e04b1cef4e28cf7e845488d7e6fbce0ff0f549fa7ce815e1865c576f1dd1f8'


def packets():
    check(digest(HERE/(trial.NAME+'.json'))==PIN)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['source']==digest(Path(trial.__file__)))
    check(data['plan']==digest(HERE/'PLAN139C.md') and data['original']==s.PIN)
    check(data['model']==digest(HERE/'table139.json'))
    check(data['consumer']==digest(p.LAB/'phase_request_preview.py'))
    check(data['cache']==digest(p.LAB/'phase_request_precompute.py'))
    return data['runs']


def equivalent(rows, tape, i, model):
    n = 0
    for mode in m.MODES:
        h = Prepared(*model)
        obj = {}
        z = iter(s.decode(tape[f'r08b/{mode}/{i}'],0,len(rows)))
        mask = iter(m.losses(len(rows),mode,i))
        for tick,group in p.groupby(rows,lambda row:row[0]):
            block = []
            for _,(request,before,item,verb),(after,status) in group:
                q = Query(request,before,obj.setdefault(item,len(obj)),verb)
                check(h.read(tick,q,q,1,2,live=True)==next(z)[1])
                block.append(Completion(q,after,status,not next(mask)))
                n += 1
            check(h.commit(tick,tuple(block),complete=True))
        check(next(z,None) is None)
    return n


def tally(cell, q, control, item, wait):
    end,dt,mask = item
    check(0<=dt<end and control>0 and mask in (1,2,4,8,16,32,63))
    exact = mask==1<<q
    cell['n'] += 1
    cell['excluded'] += int(not mask & (1<<q))
    cell['right'] += int(exact)
    cell['paired'] += int(exact and dt<min(control,LIMIT))
    cell['queued'] += int(exact and wait+dt<min(control,LIMIT))
    cell['excluded_paired'] += int(not mask & (1<<q) and dt<min(control,LIMIT))
    cell['same_time'] += int(dt==control)


def score(root):
    p.provenance(root)
    tape = s.tape()
    times = packets()
    rng = random.Random(trial.SEED)
    by_size = {}
    seen = set()
    n = 0
    model = p.models()
    for size in (1,256):
        stats = defaultdict(Counter)
        costs = defaultdict(list)
        gaps = Counter()
        for i,r in enumerate(m.source(root)):
            rows = m.incoming(r)
            if size==1:
                n += equivalent(rows,tape,i,model)
            ref = reference(r)
            key = f'{size}/{i}'
            seen.add(key)
            records,updates = map(p.unpack,times[key])
            pred = s.decode(tape[f'r08b/clean/{i}'],0,len(rows))
            check(len(records)==len(pred)==len(ref)==len(rows))
            free = [0,0]
            prev = None
            previous_cost = None
            j = 0
            for (tick,g),cost in zip(p.groupby(rows,lambda row:row[0]),updates,strict=True):
                check(type(cost) is int and cost>0)
                if prev is not None:
                    gaps['n'] += 1
                    gaps['exhausted'] += int(previous_cost>=tick-prev)
                    gaps['backlog'] += int(free[1]>tick)
                prev,previous_cost = tick,cost
                costs['update'].append(cost)
                for _ in g:
                    order,control,direct,fast = records[j]
                    expected = [0,1,2]
                    rng.shuffle(expected)
                    check(expected==order and direct[2]==fast[2]==pred[j][1])
                    costs['control'].append(control)
                    q = ref[j][3]
                    for z,(name,item) in enumerate((('direct',direct),('prepared',fast))):
                        end,dt,_ = item
                        start = max(free[z],tick)
                        wait = start-tick
                        free[z] = start+end
                        costs[name+'_delivery'].append(dt)
                        costs[name+'_end'].append(end)
                        costs[name+'_delta'].append(end-control)
                        groups = [name,name+'/'+str(q)]
                        if not ref[j][5]:
                            groups.append(name+'/inner/'+str(q))
                        for group in groups:
                            tally(stats[group],q,control,item,wait)
                    j += 1
                free[1] += cost
            check(j==len(rows))
        check(stats['direct']['n']==stats['prepared']['n']==6088)
        by_size[size] = dict(counts=stats,ns={k:clock_summary(v) for k,v in costs.items()},gaps=gaps)
    check(n==18264 and seen==set(times))
    return dict(pins=[PIN,digest(Path(__file__))],equal=n,timing=by_size)


if __name__=='__main__':
    data = score(Path(sys.argv[1]))
    for k,d in data['timing'].items():
        print(k,d['counts']['direct'],d['counts']['prepared'],d['gaps'])
        print(d['ns'])
    save('result139c',data,sys.argv[2:])
