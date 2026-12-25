"""Local first-use scoring under two controlled clocks. Never invokes a service."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
from random import Random
import sys

import capture157b as b
from score157 import (c, chronology, describe, add, reference, matching, check, digest,
                      read, save, HERE, p, LIMIT)

TIME = '0048b1b2ba8cd47cbce72ac28166eb6f1b83e145edc3074c2a7b5cb8e5b21143'


def validate(row, mode):
    check(len(row)==11 and mode in (0,1,2))
    check(all((t is None if (i==4 and not mode) or (i==5 and mode!=2)
               else type(t) is int and t>=0) for i,t in enumerate(row)))
    stamps = [v for v in row[:-1] if v is not None]
    check(stamps==sorted(stamps))
    check((1<=row[-1]<=63) if mode==2 else row[-1]==0)


def flags(plain, traced, row):
    for i,rec in enumerate((plain,traced,row)):
        validate(rec,i)
    _,sent,arrived,_,started,applied,fetched,low,_,_,_ = row
    before = started<applied<min(fetched,low,LIMIT)
    strict = before and applied<plain[7]
    return dict(strict=strict, active=strict, before_use=before,
                traced=before and applied<traced[7],
                plain_fetch=before and applied<plain[6],
                from_send=before and applied-sent<plain[7]-plain[1],
                from_arrival=before and applied-arrived<plain[7]-plain[2],
                u1=strict and started+2000<applied and applied+2000<min(fetched,low,LIMIT)
                   and applied+4000<plain[7])


def evaluate(root):
    chronology.provenance(root)
    check(digest(HERE/'times157b.json')==TIME and digest(HERE/'sealed153.json')==c.PIN)
    measured,frozen,earlier = read('times157b'), read('sealed153'), read('score157')
    check(measured['pins']==b.pins() and frozen['pins']==c.prior.pins()
          and measured['seed']==b.SEED and measured['forecasts']==c.PIN)
    batches = measured['batches']
    groups,runs,pairs,performance = (defaultdict(Counter) for _ in range(4))
    delays = defaultdict(lambda:defaultdict(list))
    rng = Random(b.SEED)
    for i,run in enumerate(p.m.source(root)):
        refs = reference(run)
        tags = chronology.ordering(run,stats=Counter())
        matches = list(matching(refs,False))
        lanes = 'two' if len({r[2] for r in refs})==2 else 'one'
        for size,mode in c.CELLS:
            name = f'{size}/{mode}'
            steps,tape = p.unpack(batches.pop(name+'/'+str(i)))
            ref_counts = [len(list(g)) for _,g in groupby(refs,lambda x:x[0])]
            check([n for n,_ in steps]==ref_counts)
            for n,cost in steps:
                check(n>0 and cost>=0)
                delays[name]['update'].append(cost)
            seal = frozen['cases'][f'r08b/{mode}/{i}']
            rows = p.unpack(seal['masks'])
            check(c.a.sealed(rows)==seal)
            outcomes = defaultdict(list)
            for ref,tag,(x,y,idx),(order,plain,traced,t) in zip(refs,tags,rows,tape,strict=True):
                perm = [0,1,2]
                rng.shuffle(perm)
                check(order==perm)
                expected = 63 if idx is None else (x,y)[idx]
                ok = flags(plain,traced,t)
                m = t[10]
                check(m==expected or (m==63 and t[5]>=LIMIT))
                primary = ref[3]
                ordered = ref[4] if tag=='before' else primary
                stats = performance[name]
                stats['n']+=1
                stats['masks_changed']+=int(m!=expected)
                stats['expired']+=int(t[5]>=LIMIT)
                stats['entry_tie']+=int(t[4]==t[5])
                stats['use_tie']+=int(t[5]==t[7])
                for k,v in ok.items():
                    stats[k]+=int(v)
                    outcomes[k].append(v and m==1<<primary)
                for k,val in dict(issued=t[0],arrived=t[2],entered=t[4],applied=t[5],
                                  first_row=t[6],first_use=t[7],handoff=t[5]-t[4],
                                  control=plain[7],control_traced=traced[7],margin=plain[7]-t[5],
                                  work_margin=t[7]-t[5]).items():
                    delays[name][k].append(val)
                for label,q in (('primary',primary),('ordered',ordered)):
                    head = f'{name}/{label}'
                    for kind in ('all',lanes):
                        for phase in ('all',f'q{q}'):
                            add(groups[f'{head}/{kind}/{phase}'],m,q,ok)
                    add(runs[f'{head}/{i}'],m,q,ok)
            for q,left,right in matches:
                for phase in ('all',f'q{q}'):
                    match = pairs[f'{name}/{phase}']
                    match['n']+=1
                    for k,v in outcomes.items():
                        match[k]+=int(v[left] and v[right])
    check(i==11 and not batches)
    comparisons = {}
    for key,d in groups.items():
        check(d['u1']<=d['strict']<=d['before_use']<=d['right']<=d['n'])
        d['both'] = d['strict']*5>=d['n']*4 and d['excluded']*20<=d['n']
        head,phase = key.rsplit('/',1)
        old = earlier['groups'][f'{head}/dispatch/{phase}']
        if not performance[key.rsplit('/',3)[0]]['masks_changed']:
            check(all(d[k]==old[k] for k in ('n','right','excluded','ambiguous')))
    for name in delays:
        check(performance[name]['n']==6088 and pairs[name+'/all']['n']==328)
        for label in ('primary','ordered'):
            head = f'{name}/{label}/all/'
            diff = {phase:groups[head+phase]['strict']-earlier['groups'][head+'dispatch/'+phase]['active']
                    for phase in ('all','q0','q1','q2','q3','q4','q5')}
            comparisons[name+'/'+label] = dict(change=diff,
                improved=diff['all']>0 and min(diff.values())>=0 and not performance[name]['masks_changed'],
                all_met=all(groups[head+f'q{j}']['both'] for j in range(6)))
    return dict(pins=[TIME,c.PIN],groups=groups,runs=runs,pairs=pairs,comparisons=comparisons,
                performance=performance,delays_ns={k:{f:describe(x) for f,x in v.items()}
                                                  for k,v in delays.items()},corporate_validation=None)


if __name__=='__main__':
    save('score157b',evaluate(Path(sys.argv[1])),sys.argv[2:])
