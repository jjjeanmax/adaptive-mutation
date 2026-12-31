"""Paired inclusion and error audit. Alternate enumeration by phase intervals."""
import sys
from pathlib import Path
from collections import Counter, defaultdict
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385e import LABELS, both
from score385d import (ALL, LANES, LOSSES, NEW, check, trials, series, digest, store,
                       external, load, add, count, pack, DELTA, compare, MS)

PAIRS=(('cover',0,1),('cover',0,2),('cover_guard',1,3))


def outcomes(r, proposed, original):
    seen=set()
    jobs=iter(zip(proposed,original,strict=True))
    intervals=[(t,q) for t,q in r['ref'] if t<r['stop']]
    ends=[t for t,q in intervals[1:]]+[r['stop']]
    for lane,group in enumerate(LANES):
        for job in r[group]:
            x,y=next(jobs)
            prior=job['start']
            for i,c in enumerate(job['calls']):
                t=c['send']
                if t>=r['stop']:
                    continue
                j,=[a for a,((s,_),e) in enumerate(zip(intervals,ends)) if s<=t<e]
                s,p=intervals[j]
                q=p if lane else 0
                first=bool(lane and j and j not in seen and s<t<s+250*MS)
                if first:
                    seen.add(j)
                yield q,first,prior+MS<c['admit'],not lane,[(a[i],b[i]) for a,b in zip(x,y,strict=True)]
                prior=c['receipt']
    check(next(jobs,None) is None)
    for j,(_,q) in enumerate(intervals):
        if j and j not in seen:
            yield q,True,False,False,None


def main():
    seal,ref=load('seal385e'),load('seal385d')
    past=load('results385d')
    check(digest(ref)==seal['prior']==past['seal'])
    run,baseline=both()
    stats={k:{a:defaultdict(Counter) for a in LABELS} for k in LOSSES}
    delta={k:defaultdict(lambda:defaultdict(Counter)) for k in LOSSES}
    failures=Counter()
    for r,pin,oldpin in zip(series('316c'),seal['series'],ref['series'],strict=True):
        x,y=list(trials(r,run)),list(trials(r,baseline))
        check(digest(x)==pin and digest(y)==oldpin)
        for q,first,early,routine,entries in outcomes(r,x,y):
            if entries is None:
                for t in stats.values():
                    for a in LABELS:
                        for label in ('first','prepared_first'):
                            count(t[a],label,q,ALL)
                            count(t[a],label+str(q),q,ALL)
                continue
            intact,old=entries[0]
            check(intact==(old[2],old[3]))
            for k,(batch,base) in zip(LOSSES,entries,strict=True):
                for a,m,full in zip(LABELS,batch,intact,strict=True):
                    check(m|full==m)
                    add(stats[k][a],m,q,first,early,routine)
                for a,i,b in PAIRS:
                    name=NEW[b]
                    if base[b]|intact[i]!=base[b]:
                        failures[name]+=1
                    compare(delta[k][name]['all'],base[b],batch[i],q)
                    if first:
                        compare(delta[k][name]['first'],base[b],batch[i],q)
    extra,other=external(run),external(baseline)
    check(digest(extra)==seal['controls'] and digest(other)==ref['controls'])
    for name,pairs in extra.items():
        for batch,refbatch in zip(pairs,other[name],strict=True):
            if name!='lost':
                check(batch==tuple(refbatch[2:4]))
            for i,a in enumerate(LABELS):
                count(stats[-1][a],name,0,batch[i])
                if name in ('full','lost','resumed'):
                    count(stats[-1][a],name+'_q3',3,batch[i])
    result=dict(seal=digest(seal),columns=past['columns'],delta_columns=list(DELTA),
                clean={},burst={},change={},prior_noninclusion=dict(failures))
    print('prior mask losses',failures)
    for a,i,b in PAIRS:
        name=NEW[b]
        clean=result['clean'][a]={key:pack(v) for key,v in stats[-1][a].items()}
        for key,row in past['clean'][name].items():
            if key not in ('lost','lost_q3'):
                check(clean[key]==row)
        out=result['burst'][a]={key:[pack(stats[k][a][key]) for k in range(32)]
                                for key in past['burst'][name]}
        change=result['change'][name]={'variant':a}
        for key in ('all','first'):
            data=change[key]=[[delta[k][name][key][c] for c in DELTA] for k in range(32)]
            for d,x,y in zip(data,out[key],past['burst'][name][key],strict=True):
                check(x[0]==y[0] and x[1]-y[1]==d[0]-d[1] and x[2]-y[2]==d[2]-d[3])
            print(a,name,key, min(x[1] for x in out[key]),max(x[1] for x in out[key]),
                  sum(x[1] for x in out[key]),sum(x[2] for x in out[key]),
                  [sum(col) for col in zip(*data)],min(d[0]-d[1] for d in data))
    store('results385e.json',result)


if __name__=='__main__':
    main()
