"""Age of errors at use and just before recorded HTTP events, without actor attribution."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
import matched119 as x
from stale117 import visible, GRID

U=x.SCALE
DUE=x.DUE*U


def account(c,ts,qs,t,item):
    k=bisect_right(ts,t)-1
    x.require(k>=0,'unlabelled')
    c['n']+=1
    if item is None:
        c['absent']+=1
        return
    cut,arrival,q=item
    x.require(0<cut<=arrival<=t<cut+DUE and q in range(7),'invalid timing')
    i=bisect_left(ts,cut)-1
    j=bisect_right(ts,arrival)-1
    x.require(0<=i<=j<=k,'interval')
    if q==6:
        c['uncertain']+=1
    elif q==qs[k]:
        c['correct']+=1
    else:
        c['wrong']+=1
        c['same_interval' if i==k else 'obsolete' if q==qs[i] else 'already_wrong']+=1
        if qs[k]==0:
            c['routine_wrong']+=1
            if i!=k and q==qs[i]:
                c['routine_obsolete']+=1
            c['routine_as_q'+str(q)]+=1
            if q==5 and i!=k and q==qs[i]:
                c['routine_obsolete_q5']+=1


def endpoint(ordered,points):
    """Just before each HTTP registration. Expire exactly on the deadline."""
    j=0
    active=None
    for use in points:
        while j<len(ordered) and ordered[j][1]<use:
            item=ordered[j]
            if active is None or item[0]>active[0]:
                active=item
            j+=1
        yield active if active and active[0]+DUE>use else None


def compute(folder,mode):
    group,meta=x.scoring.checked(folder,mode)
    original=x.read(mode+'119_result')
    x.require(original['counts']==meta and original['trace']==x.sha(x.HERE/(mode+'119_trace.json')),
              'trace')
    out={m:{k:Counter() for k in ('grid','http','legit_q0','agent_q5')} for m in x.METHODS}
    for row,answers,_ in group:
        fine=[x.clock(t['time_s']) for t in row['truth']]
        ts,qs=x.scoring.stats.reference(row)
        x.require(qs==[t['state'] for t in row['truth'][:len(qs)]],'phase')
        reads=x.ref.reads(row)
        positions=[x.clock(row['events'][r.event]['received_s']) for r in reads]
        for m,c in out.items():
            seq=[(s,a,q) for s,a,_,_,q in answers[m]]
            for t,v in zip(GRID,visible(seq,GRID),strict=True):
                account(c['grid'],[z*U for z in ts],qs,t*U,
                        (v[0]*U,v[1]*U,v[2]) if v else None)
            ordered=sorted(((s*U,a*U,q) for s,a,q in seq),key=lambda l:l[1])
            for t,v,r in zip(positions,endpoint(ordered,positions),reads,strict=True):
                x.require(qs[bisect_right(fine,t)-1]==r.phase,'label')
                account(c['http'],fine,qs,t,v)
                k='legit_q0' if r.role=='legit' and r.phase==0 else (
                   'agent_q5' if r.role=='agent' and r.phase==5 else None)
                if k:
                    account(c[k],fine,qs,t,v)
    for m,c in out.items():
        tab=original['measured']['results'][m]['grid']
        x.require(all(c['grid'][k]==tab['total'].get(k,0) for k in ('correct','wrong','uncertain','absent'))
                  and c['grid']['routine_wrong']==tab['phase'][0]['wrong']
                  and c['http']['n']==89767,'denominator or score')
        for v in c.values():
            x.require(v['n']==sum(v[k] for k in ('correct','wrong','uncertain','absent'))
                      and v['wrong']==v['same_interval']+v['obsolete']+v['already_wrong'],'audit')
    return dict(trace=original['trace'],method=out)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        report=compute(Path(folder),mode)
    x.stats.write(mode+'119_drift',report,flags)
    print(mode,report['method']['renew']['grid'])
