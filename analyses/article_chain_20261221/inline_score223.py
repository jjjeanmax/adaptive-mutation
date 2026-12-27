"""Audit clocks, task ownership, exact emitted masks and strict use deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import inline223 as m
from inline223 import HERE, a, t, f, verify_or_write, check, GAP
from score223 import decode, percentile2

LOCK = 'cea2260ff904572f3bc48aace221d0e706b9d6df261204a0fb15a6b253b9b18b'


def verify_clocks(d):
    check(m.pins()==d['pins'] and d['times']==list(m.TIMES))
    check(set(d['jobs'])=={f'{i}/{k}' for i in range(12) for k in t.frozen.MODES})
    frozen = t.sealed()
    ledgers = [Counter(),Counter()]
    for key,rows in d['jobs'].items():
        old = decode(frozen['jobs'][key])
        for (lane,order,age,prep,ans,runs),pair in zip(rows,old,strict=True):
            check(tuple(ans)==pair[:2] and set(runs)==set(t.WAYS))
            check(lane in (0,1) and 0<=order<6 and age>=0 and prep>=0)
            for name,(times,n,total) in runs.items():
                check(0<=times[0] and len(times)==5 and times==sorted(times))
                # Every compression of the same block in a triplet agrees.
                check((n,total)==tuple(runs['control'][1:]) and 0<n and 0<total<=n*255)
                for k,mask in enumerate(ans):
                    ledgers[lane][name,k,63 if name=='control' else mask] += n
    check(d['ledgers']==[sorted([*k,v] for k,v in lane.items()) for lane in ledgers])


def sealed():
    d = json.loads(m.DATA.read_bytes())
    check(verify_or_write(m.DATA,d,False)==LOCK)
    verify_clocks(d)
    return d


def gates(times,runs,budget):
    issue,choice,ready,use,end = times
    original = runs['control'][0][3]
    limit = min(row[0][3] for row in runs.values())
    timely = issue<=choice<use<end<GAP
    shared = timely and choice<limit
    return dict(timely=timely,common=shared,budget=shared and budget,
                ahead=timely and use<original,ahead_budget=timely and use<original and budget)


def audit(root):
    d = sealed()
    cells = defaultdict(Counter)
    stamps = defaultdict(list)
    for i,rec in enumerate(f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            rows = d['jobs'][f'{i}/{mode}']
            flags = {}
            n = 0
            previous = [0,0]
            for at,group in m.w.schedule(f.m.incoming(rec),set()):
                prepared = {}
                for token,actor,visible,_,_,_ in group:
                    check(str(n)==token)
                    lane,order,age,prep,ans,runs = rows[n]
                    check(lane==actor and age==(at+1-previous[lane] if previous[lane] else 0))
                    if lane not in prepared:
                        check(prep>0)
                        prepared[lane] = prep
                        stamps[mode+'/prep'].append(prep)
                    else:
                        check(prep==0)
                    available = 0<prepared[lane]<age
                    cells[mode+'/prep'].update(n=1,unknown=int(not age),
                                               insufficient=int(age>0 and not available))
                    y = refs[n][3]
                    for name,(times,_,_) in runs.items():
                        key = f'{mode}/{name}'
                        for label,value in zip(m.TIMES,times,strict=True):
                            stamps[key+'/'+label].append(value)
                        ctrl = runs['control'][0][3]
                        stamps[key+'/shift'].append(times[3]-ctrl)
                        if name=='control':
                            continue
                        tests = gates(times,runs,name=='direct' or available)
                        price = prep if name=='prepared' else 0
                        position = 'first' if t.ORDERS[order][0]=='control' else 'later'
                        for group_name in ('cost',position):
                            cells[key+'/'+group_name].update(n=1,prep_ns=price,use_ns=times[3],
                                earlier_direct=int(times[3]<runs['direct'][0][3]),
                                earlier_with_prep=int(times[3]+price<runs['direct'][0][3]),
                                correct_ahead=int(ans[0]==1<<y and tests['ahead']),
                                finished_ahead=int(ans[0]==1<<y and times[4]<ctrl and tests['timely']))
                        cells[key+'/clock'].update(n=1,shifted=int(times[3]>ctrl),
                            equal=int(times[3]==ctrl),tie_choice=int(times[1]==ctrl),
                            **{k:int(v) for k,v in tests.items()})
                        flags[name,n] = tests
                        for mask,cut in zip(ans,t.frozen.CUTS,strict=True):
                            match = mask==1<<y
                            for field in ('all',f'q{y}',*([f'first_q{y}'] if n in first else [])):
                                cell = cells[f'{key}/{cut}/{field}']
                                cell.update(n=1,correct=int(match),excluded=int(not mask&(1<<y)),
                                    **{k:int(match and v) for k,v in tests.items()})
                    n += 1
                for lane in prepared:
                    previous[lane] = at+1
            check(n==len(refs)==len(rows))
            for q,l,r,_ in pairs:
                for name in ('direct','prepared'):
                    for k,cut in enumerate(t.frozen.CUTS):
                        both = rows[l][4][k]==1 and rows[r][4][k]==1<<q
                        for field in ('pairs',f'pairs_q{q}'):
                            key = f'{mode}/{name}/{cut}/{field}'
                            cells[key].update(n=1,correct=int(both),
                                 **{x:int(both and v and flags[name,r][x]) for x,v in flags[name,l].items()})
    return dict(script=a.c.digest(Path(__file__)),seal=LOCK,cells=cells,
                twice_ns_median_p95={k:[percentile2(v,50),percentile2(v,95)] for k,v in stamps.items()},
                corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(HERE/'inline_score223.json',result,len(sys.argv)==3))
