"""Paired scoring of 387B and aggregates for all prefix depths."""
from bisect import bisect_right
from collections import defaultdict, Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture387b import models
from capture387b import (series, check, replay, routine, ALL, load, digest, store,
                        LANES, BURST, DEPTHS)

COLUMNS=('n','full','simple','exact','short','long','simple_excluded',
         'exact_excluded','short_excluded','long_excluded')


def add(stats,label,q,full,values):
    t=stats[label]
    bit=1<<q
    require=full & bit
    check(require and (values[0]|values[1])==values[0] and full|values[1]==values[1])
    t.update(dict(zip(COLUMNS,[1,int(full==bit)]+[int(x==bit) for x in values]
                              +[int(not x&bit) for x in values],strict=True)))


def grade(r,packets,stats):
    bounds=[s for s,q in r['ref'] if s<r['stop']]
    used=set()
    jobs=iter(packets)
    for lane,group in enumerate(LANES):
        for job in r[group]:
            answers=next(jobs)
            for i,c in enumerate(job['calls']):
                t=c['send']
                if t>=r['stop']:
                    break
                j=bisect_right(bounds,t)-1
                check(j>=0)
                q=r['ref'][j][1] if lane else 0
                first=bool(lane and j>0 and j not in used and bounds[j]<t<bounds[j]+250000000)
                if first:
                    used.add(j)
                for k,packet in zip(range(-1,32),answers,strict=True):
                    full,rows=packet[i]
                    for d,values in zip(DEPTHS if k==-1 else BURST,rows,strict=True):
                        table=stats[k,d]
                        add(table,'all',q,full,values)
                        add(table,'q'+str(q),q,full,values)
                        if i>d:
                            add(table,'truncated',q,full,values)
                        if first:
                            add(table,'first',q,full,values)
                            add(table,'first'+str(q),q,full,values)
                            if i>d:
                                add(table,'truncated_first',q,full,values)
    check(next(jobs,None) is None)
    for j in range(1,len(bounds)):
        if j not in used:
            q=r['ref'][j][1]
            for t in stats.values():
                for label in ('first','first'+str(q)):
                    add(t,label,q,ALL,(ALL,)*4)


def packed(t):
    return {k:[v[c] for c in COLUMNS] for k,v in t.items()}


def main():
    seal=load('seal387b')
    ref=load('results387')
    estimate,sizes=models()
    check(seal['sizes']==sizes)
    stats={(k,d):defaultdict(Counter) for k in range(-1,32) for d in (DEPTHS if k<0 else BURST)}
    for r,pin in zip(series('316c'),seal['records'],strict=True):
        packets=list(replay(r,estimate))
        check(digest(packets)==pin)
        grade(r,packets,stats)
    controls=list(routine(estimate))
    check(digest(controls)==seal['routine'])
    for n,(full,variants) in controls:
        for d,values in zip(DEPTHS,variants,strict=True):
            add(stats[-1,d],'extra',0,full,values)
            if n>d:
                add(stats[-1,d],'extra_shortened',0,full,values)
    for (k,d),table in stats.items():
        prev=ref['clean'][str(d)] if k<0 else ref['bursts'][str(d)][k]
        for label,v in table.items():
            check(prev[label][:2]==[v['n'],v['full']])
            if label.startswith('truncated') or label=='extra_shortened':
                check(prev[label][3]==v['simple'])
        if k<0:
            s=packed(table)
            print(d,s['all'],s['first'],s['extra'],s['truncated'][:4])
    result=dict(columns=list(COLUMNS),seal=digest(seal),
                clean={str(d):packed(stats[-1,d]) for d in DEPTHS},
                bursts={str(d):[packed(stats[k,d]) for k in range(32)] for d in BURST})
    store('results387b.json',result)


if __name__=='__main__':
    main()
