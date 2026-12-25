"""Audit fixed predictions and per-invocation delivery, including negative controls."""
from collections import Counter, defaultdict
from pathlib import Path
import random
import sys
import local139b as trial
import score139 as s
from score139 import p, read, HERE, check, digest, save, ALL, reference, m
from phase_request_routine import Work, include_routine
from phase_request_history import Query, LIMIT
from score130 import clock_summary

PIN = 'f96565ee82e61cb49d8b7c4f87c4bc47ace9fa84746ffdc3f8a14672a57d5b3a'


def packets():
    check(digest(HERE/(trial.NAME+'.json'))==PIN)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED and data['source']==digest(Path(trial.__file__)))
    check(data['plan']==digest(HERE/'PLAN139B.md') and data['reference']==s.PIN)
    check(data['model']==digest(HERE/'table139.json'))
    check(data['receiver']==digest(p.LAB/'phase_request_preview.py'))
    return data['runs']


def audit(row, expected, first):
    order,control,end,a,b,c,mask,used=row
    check(all(type(n) is int for n in row))
    check(order==first and control>0 and end>0 and 0<=a<=b<=c and mask==expected)
    check(used in (ALL,mask))
    check(c>=min(end,LIMIT) or used==mask)
    check(c<LIMIT or used==ALL)


def tally(counter, row, q):
    _,control,end,_,_,c,mask,used=row
    right = mask==1<<q
    active = c<min(end,LIMIT)
    counter['n'] += 1
    counter['right'] += int(right)
    counter['excluded'] += int(not mask & (1<<q))
    counter['unknown'] += int(mask==ALL)
    counter['timely'] += int(active and used==1<<q)
    counter['excluded_timely'] += int(active and not used & (1<<q))
    counter['paired'] += int(active and used==1<<q and c<control)
    counter['late'] += int(not active)


def matched_control():
    stats = defaultdict(Counter)
    samples = s.normal(*p.models())
    check({k:[list(a) for a in v] for k,v in samples.items()}==read('result139')['controls'])
    for k,outcomes in samples.items():
        for j,(base,run) in enumerate(outcomes):
            active = Work('session','routine',Query(str(j),'a',99,'POST'),'inbox',2,100)
            doc = active._replace(registered=1)
            for name,mask in [('base',base),('run',run)]:
                for kind,ledger in [('match',doc),('other',doc._replace(task='other')),('lost',None)]:
                    result = include_routine(mask,ledger,active,3,4,live=True)
                    check(result & mask==mask)
                    row = stats[name+'/'+kind]
                    row['n'] += 1
                    row['right'] += int(result==1)
                    row['excluded'] += int(not result&1)
                    row['ambiguous'] += int(result.bit_count()>1)
                    row['active_kept'] += int(mask>1 and result & mask==mask)
    return stats


def score(root):
    p.provenance(root)
    tape = s.tape()
    times = packets()
    rng = random.Random(trial.SEED)
    by_size = {}
    seen = set()
    for size in trial.SIZES:
        stats = defaultdict(Counter)
        costs = defaultdict(list)
        for i,r in enumerate(m.source(root)):
            ref = reference(r)
            key = f'{size}/{i}'
            seen.add(key)
            rows = p.unpack(times[key])
            pred = s.decode(tape[f'r08b/clean/{i}'],0,len(rows))
            pos = Counter()
            for item,row,answer in zip(ref,rows,pred,strict=True):
                audit(row,answer[1],rng.getrandbits(1))
                q = item[3]
                order,control,end,a,b,c,mask,used=row
                for name,x in [('control',control),('observed',end),('receive',a),
                               ('compute',b-a),('deliver',c),('delta',end-control)]:
                    costs[name].append(x)
                for k in ('all','phase/'+str(q),'order/'+str(order),'run/'+str(i)):
                    tally(stats[k],row,q)
                if not item[5]:
                    tally(stats['inner/'+str(q)],row,q)
                    if q==2:
                        pos[item[7]] += 1
                        if pos[item[7]]<=4:
                            tally(stats['early2'],row,q)
        check(stats['all']['n']==6088)
        by_size[size] = dict(counts=stats,ns={k:clock_summary(v) for k,v in costs.items()})
    check(seen==set(times))
    return dict(pins=[PIN,digest(Path(__file__)),digest(p.LAB/'phase_request_routine.py')],
                timing=by_size,controls=matched_control())


if __name__=='__main__':
    data = score(Path(sys.argv[1]))
    for k,d in data['timing'].items():
        print(k,d['counts']['all'],d['counts']['early2'])
        print(d['ns'])
    print(dict(data['controls']))
    save('result139b',data,sys.argv[2:])
