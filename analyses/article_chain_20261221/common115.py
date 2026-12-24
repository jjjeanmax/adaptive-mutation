"""Paired full-duration comparison on the same timeline, using only saved predictions."""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal,localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from score115 import certified,read,require,stats,s,b
from visible111 import _timeline


def lookup(held):
    times=[t for t,_,_ in held]
    def at(t,q):
        j=bisect_right(times,t)-1
        if j<0 or t>=(held[j][1]+4)*s.STEP+s.DUE:
            return 'absent'
        value=held[j][2]
        return 'uncertain' if value==6 else 'correct' if value==q else 'wrong'
    return at


def intersection(ref,first,second,stop=s.STOP):
    ts,qs=ref
    require(len(ts)==len(qs) and ts[0]>=0 and ts[0]<stop and
            all(a<b for a,b in zip(ts,ts[1:])), 'reference')
    cuts={t for t in ts if t<stop}
    cuts.add(stop)
    for events in first,second:
        for t,i,q in events:
            require(0<=q<=6 and t>=(i+4)*s.STEP,'decision')
            cuts.update(x for x in (t,(i+4)*s.STEP+s.DUE) if ts[0]<x<stop)
    cuts=sorted(cuts)
    a,z=lookup(first),lookup(second)
    out=[Counter() for _ in range(6)]
    for left,right in zip(cuts,cuts[1:]):
        q=qs[bisect_right(ts,left)-1]
        out[q][a(left,q)+'/'+z(left,q)]+=right-left
    require(sum(c.total() for c in out)==stop-ts[0],'time balance')
    return out


def change(c,key):
    return sum((int(k.endswith('/'+key))-int(k.startswith(key+'/')))*d for k,d in c.items())


def output(c):
    return dict(joint_ns={k:format(v,'f') for k,v in c.items()},
                delta_ns={k:format(change(c,k),'f') for k in ('wrong','correct','uncertain','absent')})


def audit(root,mode):
    known=read(mode+'115_result')
    pin=b.sha(b.HERE/(mode+'115_trace.json'))
    require(pin==known['trace'],'trace reference')
    tables={m:[Counter() for _ in range(6)] for m in ('confirm','separate','unlinked')}
    streams={m:Counter() for m in tables}
    for r,calls,*_ in certified(root,mode):
        ref=stats.reference(r)
        next_held=_timeline(calls['linked'])[0]
        for m,t in tables.items():
            previous=_timeline(calls[m])[0]
            spans=intersection(ref,previous,next_held)
            for x,y in zip(t,spans,strict=True):
                x.update(y)
            delta=change(sum(spans,Counter()),'wrong')
            streams[m]['more' if delta>0 else 'less' if delta<0 else 'same']+=1
    results=known['results']
    for m,t in tables.items():
        require(streams[m].total()==216,'stream coverage')
        for q in (0,5):
            for key in ('correct','wrong'):
                col=f'q{q}_{key}_ns'
                a,z=(Decimal(results[name]['total']['visible'][col]) for name in (m,'linked'))
                require(change(t[q],key)==z-a,'visible time')
        require(sum(c.total() for c in t)+Decimal(results[m]['total']['visible']['unlabelled_ns'])
                ==216*s.STOP,'duration')
    return dict(trace=pin,comparison={m:dict(streams_wrong=streams[m],phases=[output(c) for c in t],
                 total=output(sum(t,Counter()))) for m,t in tables.items()})


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        data={m:audit(Path(folder),m) for m in b.CONDITIONS}
        stats.write('common115_result',data,flags)
