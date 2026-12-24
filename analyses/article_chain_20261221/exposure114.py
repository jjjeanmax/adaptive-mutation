"""Account for the lifetime of changed answers after receipt. No new tuning."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import Decimal,localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score114 import certified,read,stats,s,require
from visible111 import _timeline


def difference(ref,base,trial):
    ts,qs=ref
    held,status=_timeline(trial)
    edges={idx:(held[k+1][0] if k+1<len(held) else s.STOP)
           for k,(_,idx,_) in enumerate(held)}
    count=Counter()
    span=Counter()
    for i,(old,new) in enumerate(zip(base,trial,strict=True)):
        if old==new:
            continue
        cut,at,_,off,q=new
        require(old[0]==cut and old[1]==at and old[3]==off,'packet time')
        orig=old[4]
        require((orig,q) in ((6,2),(6,3),(1,6)),'unexpected change')
        count['changes']+=1
        if at>=s.STOP:
            count['outside']+=1
            continue
        j=bisect_right(ts,at)-1
        k=bisect_left(ts,cut)-1
        require(0<=k<=j,'reference')
        if q==6:
            kind='lost' if orig==qs[j] else 'avoided'
        elif q==qs[j]:
            kind='gain'
        else:
            kind='wrong'
            count['wrong_already_at_request' if q!=qs[k] else 'wrong_after_transition']+=1
        count[kind]+=1
        count[kind+'_'+status[i]]+=1
        if status[i]!='held':
            continue
        stop=min(edges[i],cut+s.DUE)
        require(at<stop,'empty interval')
        while at<stop:
            end=min(stop,ts[j+1]) if j+1<len(ts) else stop
            phase=qs[j]
            outcome='correct' if (orig if q==6 else q)==phase else 'incorrect'
            effect=('removed_' if q==6 else 'added_')+outcome
            span[effect]+=end-at
            span[f'q{phase}_'+effect]+=end-at
            at=end
            j+=1
    return count,span


def summarize(archive):
    count=Counter()
    span=Counter()
    for r,calls,*_ in archive:
        one,times=difference(stats.reference(r),calls['confirm'],calls['separate'])
        count.update(one)
        span.update(times)
        for k in ('wrong','lost','avoided','gain'):
            count[k+'_streams']+=int(one[k]>0)
            count[k+'_held_streams']+=int(one[k+'_held']>0)
    require(sum(count[k] for k in ('outside','wrong','lost','avoided','gain'))==count['changes'],'edits')
    for k in ('wrong','lost','avoided','gain'):
        require(count[k]==sum(count[k+'_'+w] for w in ('held','expired','older','same_packet')),'states')
    return count,span


def compute(folder,mode):
    result=read(mode+'114_result')
    expected=result['comparisons']['confirm']['edits']
    count,span=summarize(certified(folder,mode))
    require(count['changes']==expected['total'] and count['outside']==expected['outside'],'changes')
    a,b=[result['results'][m]['total'] for m in ('confirm','separate')]
    require(count['wrong']-count['avoided']==b['totals']['use_wrong']-a['totals']['use_wrong'],
            'receipt errors')
    for q in (0,5):
        for effect,kind in [('correct','correct'),('incorrect','wrong')]:
            key=f'q{q}_{kind}_ns'
            delta=Decimal(b['visible'][key])-Decimal(a['visible'][key])
            require(delta==span[f'q{q}_added_{effect}']-span[f'q{q}_removed_{effect}'],'held times')
    return dict(trace=result['trace'],counts=count,delta_ns={k:format(x,'f') for k,x in span.items()})


if __name__=='__main__':
    folder,*opts=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        stats.write('exposure114_result',{m:compute(Path(folder),m) for m in ('single','bursts')},opts)
