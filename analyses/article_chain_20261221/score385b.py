"""Paired scoring. Model at registration, contents at send and first send only."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture385b import (ALL, ARMS, HERE, LANES, LOSSES, check, controls, digest,
                         predict_job, project, series, store, train, train_seal)

BASE = 'old'
LABELS = (*ARMS,BASE)
MS = 1_000_000


def count(table, key, phase, mask):
    table[key].update(n=1, correct=int(mask == 1 << phase),
                      excluded=int(not (mask & 1 << phase)), all=int(mask==ALL))


def add(stats, mask, q, first, ready, routine):
    count(stats,'all',q,mask)
    count(stats,'q'+str(q),q,mask)
    count(stats,'prepared',q,mask if ready else ALL)
    if routine:
        count(stats,'routine',q,mask)
    if first:
        count(stats,'first'+str(q),q,mask)
        count(stats,'first',q,mask)
        count(stats,'prepared_first'+str(q),q,mask if ready else ALL)
        count(stats,'prepared_first',q,mask if ready else ALL)


def grade(row, projections, scores, budgets):
    series_end = row['stop']
    events = [(t,q) for t,q in row['ref'] if t < series_end]
    times = [t for t,q in events]
    stop = times[1:]+[series_end]
    jobs = iter(projections)
    used = set()
    for lane, field in enumerate(LANES):
        for job in row[field]:
            packet = next(jobs)
            prior = job['start']
            for i,c in enumerate(job['calls']):
                t = c['send']
                if t>=series_end:
                    break
                j=bisect_right(times,t)-1
                check(j>=0 and prior<c['admit']<=c['enter']<=c['ready']<t)
                q = events[j][1] if lane else 0
                first = bool(lane and j>0 and j not in used
                             and times[j]<t<min(stop[j],times[j]+250*MS))
                if first:
                    used.add(j)
                early = prior + MS < c['admit']
                budgets.update(n=1,ready=int(early),first=int(first),early=int(first and early))
                prior = c['receipt']
                for k,answers in zip(LOSSES,packet,strict=True):
                    for a, pair in zip(ARMS,answers[i],strict=True):
                        mask = pair[c['verb']]
                        if k>=0:
                            clean = packet[0][i][ARMS.index(a)][c['verb']]
                            check(mask in (ALL,clean))
                        add(scores[k][a],mask,q,first,early,not lane)
                prior_code = c['answer'][1][0]
                mask = ALL if prior_code==6 else 1<<prior_code
                add(scores[-1][BASE],mask,q,first,True,not lane)
    check(next(jobs,None) is None)
    for j,(at,q) in enumerate(events):
        if not j or j in used:
            continue
        for arms in scores.values():
            for table in arms.values():
                for label in ('first','prepared_first'):
                    count(table,label+str(q),q,ALL)
                    count(table,label,q,ALL)


def pack(a):
    return [a['n'],a['correct'],a['excluded'],a['all']]


def main():
    seal=json.loads((HERE/'seal385b.json').read_bytes())
    tables = train()
    check(train_seal(tables)==seal['tables'])
    scores={i:{a:defaultdict(Counter) for a in (ARMS if i>=0 else LABELS)} for i in LOSSES}
    budgets=Counter()
    for row,pin in zip(series('316c'),seal['series'],strict=True):
        projections=project(row,tables)
        check(digest(projections)==pin)
        grade(row,projections,scores,budgets)
    control = controls('routine316')
    predictions=[predict_job(tables,r['calls']) for r in control]
    check(digest(predictions)==seal['control'])
    for row,answer in zip(control,predictions,strict=True):
        method = row['calls'][-1]['method']
        check(method==0)
        for a,pair in zip(ARMS,answer[-1],strict=True):
            count(scores[-1][a],'control',0,pair[method])
    result = dict(seal=digest(seal),budget=dict(budgets),columns=['n','correct','excluded','all'],
                  clean={a:{k:pack(c) for k,c in groups.items()} for a,groups in scores[-1].items()},
                  burst={})
    for a in LABELS:
        t = result['clean'][a]
        check(t['all'][0] == 2141 and t['first'][0] == 143 and t['routine'][0]==1624)
        print(a, t['all'], t['routine'], t.get('control'), t['first'], t['prepared_first'])
        print('first', [t['first'+str(q)][1:3] for q in range(6)])
        if a!=BASE:
            keys=('all','first','routine','prepared_first',*('first'+str(q) for q in range(6)))
            result['burst'][a]={key:[pack(scores[k][a][key]) for k in range(32)] for key in keys}
    old=result['clean'][BASE]
    check(old['all'][1:3]==[1858,6])
    print(budgets)
    store('results385b.json',result)


if __name__=='__main__':
    main()
