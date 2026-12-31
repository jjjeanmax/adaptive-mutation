"""Paired replay, including first sends and the denominator actually truncated."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture387 import (models, routine, replay, DEPTHS, BURST, check, digest, store, series, LANES)
from score385d import load, MS, ALL
from capture385c import paired

COLUMNS=['n','original','reset','resume','reset_excluded','resume_excluded',
         'reset_gain_over_original','reset_lost_original','resume_lost_original',
         'resume_lost_reset','original_excluded']


def add(table,label,q,full,pair):
    reset,resume=pair
    bit=1<<q
    check((full|resume)==resume and (reset|resume)==resume)
    values=(1,full==bit,reset==bit,resume==bit,not reset&bit,not resume&bit,
            reset==bit and full!=bit,reset!=bit and full==bit,
            resume!=bit and full==bit,resume!=bit and reset==bit,not full&bit)
    table[label].update(dict(zip(COLUMNS,map(int,values),strict=True)))


def grade(r,predictions,stats):
    bounds=[s for s,q in r['ref'] if s<r['stop']]
    used=set()
    jobs=iter(predictions)
    for lane,group in enumerate(LANES):
        for j in r[group]:
            packets=next(jobs)
            for i,c in enumerate(j['calls']):
                t=c['send']
                if t>=r['stop']:
                    break
                k=bisect_right(bounds,t)-1
                check(k>=0)
                q=r['ref'][k][1] if lane else 0
                first=bool(lane and k>0 and k not in used and bounds[k]<t<bounds[k]+250*MS)
                if first:
                    used.add(k)
                for shift,packet in zip(range(-1,32),packets,strict=True):
                    full,values=packet[i]
                    for depth,pair in zip(DEPTHS if shift<0 else BURST,values,strict=True):
                        table=stats[shift,depth]
                        add(table,'all',q,full,pair)
                        add(table,'q'+str(q),q,full,pair)
                        if i>depth:
                            add(table,'truncated',q,full,pair)
                        if not lane:
                            add(table,'routine',q,full,pair)
                        if first:
                            add(table,'first',q,full,pair)
                            add(table,'first'+str(q),q,full,pair)
                            if i>depth:
                                add(table,'truncated_first',q,full,pair)
    check(next(jobs,None) is None)
    for k in range(1,len(bounds)):
        if k not in used:
            q=r['ref'][k][1]
            for t in stats.values():
                for label in ('first','first'+str(q)):
                    add(t,label,q,ALL,(ALL,ALL))


def simple(t):
    return {k:[v[c] for c in COLUMNS] for k,v in t.items()}


def main():
    seal=load('seal387')
    ref=load('results385e')
    predict,size=models()
    check(seal['reachable']==size)
    stats={(k,d):defaultdict(Counter) for k in range(-1,32) for d in (DEPTHS if k<0 else BURST)}
    for r,pin in zip(series('316c'),seal['records'],strict=True):
        predictions=list(replay(r,predict))
        check(digest(predictions)==pin)
        grade(r,predictions,stats)
    controls=list(routine(predict))
    check(digest(controls)==seal['routine'])
    for name,length,full,values in controls:
        for d,pair in zip(DEPTHS,values,strict=True):
            table=stats[-1,d]
            add(table,'extra',0,full,pair)
            if length>d:
                add(table,'extra_shortened',0,full,pair)
    pair=predict(((0,200),),0)
    check(digest(pair)==seal['resumed'])
    n=0
    for p in paired():
        check(p['resumed']==((0,200),))
        n+=1
    print('matched replay',pair,n)
    for (k,d),table in stats.items():
        for key in ('all','first','routine',*('first'+str(q) for q in range(6)),
                    *('q'+str(q) for q in range(6))):
            row=table[key]
            expected=(ref['clean']['cover'][key] if k<0 else ref['burst']['cover'][key][k])
            check([row['n'],row['original'],row['original_excluded']]==expected[:3])
        if k<0:
            s=simple(table)
            print(d,[s.get(a,[])[:6] for a in ('all','truncated','first','extra')])
    result=dict(columns=COLUMNS,seal=digest(seal),control=dict(n=n,reset=pair[0],resume=pair[1]),
                clean={str(d):simple(stats[-1,d]) for d in DEPTHS},
                bursts={str(d):[simple(stats[k,d]) for k in range(32)] for d in BURST})
    store('results387.json',result)


if __name__=='__main__':
    main()
