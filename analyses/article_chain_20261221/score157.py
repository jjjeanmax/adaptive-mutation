"""Join the sealed offsets to the old reference only after capture.

The two clocks below refer to separate experiments. The historical corpus
supplies conditional labels and observations only. Local elapsed times apply
to new SQLite calls only. No mixing with historical wall-clock timestamps.
"""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import sys

import capture157 as c
from capture157 import check, digest, read, save, HERE, p, LIMIT
import reference_order146 as chronology
from score138 import reference, matching

TIME = '52278381cefb8c1be234ee1c7a6357829b428f54ae02e837b7642470e49b8875'
METHODS = ('signal','dispatch')


def validate(t, *, method):
    check(method in (0,1,2) and len(t)==(11 if method else 7))
    check(all(type(x) is int and x>=0 for x in t))
    sent, accepted, entered, fetched, low, high, done = t[:7]
    check(accepted<=entered<=fetched<=low<=high<=done)
    # A worker may already be running while the owner's send returns.
    if method:
        issued, received, applied, mask = t[7:]
        check(sent<=issued<=received<=applied and 1<=mask<=63)
        check(method!=1 or entered<=issued)


def eligible(t, ctrl, u):
    check(type(u) is int and u>=0)
    applied = t[9]
    return (applied+2*u < min(LIMIT,t[4]) and
            applied+4*u < ctrl[4])


def flags(t, ctrl):
    validate(ctrl,method=0)
    ontime = eligible(t,ctrl,0)
    applied,entered = t[9],t[2]
    # The first row can have been fetched but not consumed yet.
    return dict(strict=ontime, before_use=applied<t[4], after_use=applied>=t[5],
                before_fetch=applied<t[3], before_entry=applied<entered,
                before_accept=applied<t[1], before_finish=applied<t[6],
                active=ontime and entered<applied,
                accepted=ontime and t[1]<applied,
                no_transport=ontime and applied<ctrl[4]-ctrl[1],
                received_by_deadline=t[8]<min(t[4],LIMIT,ctrl[4]),
                u1=eligible(t,ctrl,1000),u10=eligible(t,ctrl,10000))


def add(group,m,q,ok):
    bit = 1<<q
    correct = m==bit
    group['n']+=1
    group['right']+=int(correct)
    group['excluded']+=int(not m&bit)
    group['ambiguous']+=int(m.bit_count()>1)
    group['maximal']+=int(m==63)
    for k,v in ok.items():
        group[k]+=int(v and correct)


def describe(items):
    values = sorted(items)
    n = len(values)
    return dict(n=n,min=values[0],median_low=values[(n-1)//2],median_high=values[n//2],
                p95=values[(95*n+99)//100-1],max=values[-1])


def finish(row):
    check(row['n']>0 and row['right']>=row['strict']>=row['u1']>=row['u10'])
    check(row['strict']<=row['before_use'] and row['active']<=row['strict'])
    row['both'] = bool(5*row['strict']>=4*row['n'] and 20*row['excluded']<=row['n'])


def evaluate(root):
    chronology.provenance(root)
    check(digest(HERE/'times157.json')==TIME and digest(HERE/'sealed153.json')==c.PIN)
    measured, frozen = read('times157'), read('sealed153')
    check(measured['pins']==c.pins() and frozen['pins']==c.prior.pins()
          and measured['seed']==c.SEED and measured['forecasts']==c.PIN)
    batches = measured['batches']
    groups,runs,deltas,pairs,performance = (defaultdict(Counter) for _ in range(5))
    delays = defaultdict(lambda:defaultdict(list))
    rng = Random(c.SEED)
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        tags = chronology.ordering(run,stats=Counter())
        matches = list(matching(refs,False))
        lanes = 'two' if len({r[2] for r in refs})==2 else 'one'
        for size,mode in c.CELLS:
            name = f'{size}/{mode}'
            steps,tape = p.unpack(batches.pop(name+'/'+str(i)))
            ref_counts = [len(list(g)) for _,g in groupby(refs,lambda x:x[0])]
            check([n for n,_,_ in steps]==ref_counts)
            for n,cost1,cost2 in steps:
                check(n>0 and min(cost1,cost2)>=0)
                delays[name+'/signal']['update'].append(cost1)
                delays[name+'/dispatch']['update'].append(cost2)
            seal = frozen['cases'][f'r08b/{mode}/{i}']
            rows = p.unpack(seal['masks'])
            check(c.a.sealed(rows)==seal)
            outcomes = defaultdict(list)
            for ref,tag,(x,y,idx),(order,ctrl,t1,t2) in zip(refs,tags,rows,tape,strict=True):
                perm = [0,1,2]
                rng.shuffle(perm)
                check(order==perm)
                expected = 63 if idx is None else (x,y)[idx]
                primary = ref[3]
                ordered = ref[4] if tag=='before' else primary
                for j,(method,t) in enumerate(zip(METHODS,(t1,t2),strict=True),1):
                    validate(t,method=j)
                    m = t[10]
                    check(m==(63 if t[9]>=LIMIT else expected))
                    key = f'{name}/{method}'
                    ok = flags(t,ctrl)
                    performance[key]['n']+=1
                    performance[key]['expired']+=int(t[9]>=LIMIT)
                    performance[key]['strict_lost_to_control']+=int(ok['before_use'] and not ok['strict'])
                    for k,v in ok.items():
                        performance[key][k]+=int(v)
                    for k,value in dict(control=ctrl[4],control_service=ctrl[4]-ctrl[1],
                                        accepted=t[1],entry=t[2],low=t[4],issued=t[7],
                                        received=t[8],applied=t[9],margin=t[4]-t[9]).items():
                        delays[key][k].append(value)
                    for label,q in (('primary',primary),('ordered',ordered)):
                        head = f'{name}/{label}'
                        for kind in ('all',lanes):
                            for phase in ('all',f'q{q}'):
                                add(groups[f'{head}/{kind}/{method}/{phase}'],m,q,ok)
                        add(runs[f'{head}/{method}/{i}'],m,q,ok)
                        outcomes[label,method].append(m==1<<q and ok['strict'])
                for label in ('primary','ordered'):
                    left,right = [outcomes[label,k][-1] for k in METHODS]
                    delta = deltas[f'{name}/{label}']
                    delta['gained']+=int(right and not left)
                    delta['lost']+=int(left and not right)
                    delta['masks_changed']+=int(t1[10]!=t2[10])
            for q,left,right in matches:
                for method in METHODS:
                    hits = outcomes['primary',method]
                    for phase in ('all',f'q{q}'):
                        match = pairs[f'{name}/{method}/{phase}']
                        match['n']+=1
                        match['strict']+=int(hits[left] and hits[right])
    check(i==11 and not batches)
    for row in (*groups.values(),*runs.values()):
        finish(row)
    for key,delta in deltas.items():
        def at(method,phase='all'):
            return groups[f'{key}/all/{method}/{phase}']
        check(at('signal')['n']==at('dispatch')['n']==6088)
        check(at('signal')['strict']+delta['gained']-delta['lost']==at('dispatch')['strict'])
        delta['improved'] = (not delta['masks_changed'] and delta['gained']>delta['lost'] and
                             all(at('signal',f'q{k}')['strict']<=at('dispatch',f'q{k}')['strict']
                                 for k in range(6)))
        for method in METHODS:
            delta[method+'_all_met'] = all(at(method,f'q{k}')['both'] for k in range(6))
    for key in delays:
        check(pairs[key+'/all']['n']==328 and performance[key]['n']==6088)
    return dict(pins=[TIME,c.PIN],groups=groups,runs=runs,pairs=pairs,delta=deltas,
                performance=performance,delays_ns={k:{f:describe(x) for f,x in v.items()}
                                                  for k,v in delays.items()},corporate_validation=None)


if __name__=='__main__':
    save('score157',evaluate(Path(sys.argv[1])),sys.argv[2:])
