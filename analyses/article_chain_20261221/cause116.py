"""Audit changed application instants after replay. No actor labels enter the receiver."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lease116 import STEP, GRID, b, s, stats, read, require, packets, timeline, clocks, at
from lag115 import Journal, selected, frozen, exact, witnesses, visible_events, classify


def reason(ref, stamp, cut, rx, use, prediction):
    ts,qs=ref
    require(rx<=use<cut+STEP,'outside preview')
    if qs[bisect_right(ts,use)-1]==prediction:
        return 'correct'
    cause=classify(ref,stamp,cut,rx,prediction)
    return 'changed_after_receipt' if cause=='correct' else cause


def audit(folder,mode,errors):
    trace=read(mode+'115_trace')
    reference=read(mode+'116_result')
    checks=reference['clocks']['recorded']
    require(reference['trace']==b.sha(b.HERE/(mode+'115_trace.json')),'trace')
    changed=Counter()
    gross=Counter()
    phase=[Counter() for q in range(6)]
    why=Counter()
    n=0
    for (r,events,batches,aux,base,new),saved in zip(frozen(folder,mode,trace),trace['runs'],strict=True):
        rows=s.p.decode(saved[3])
        rx=clocks(rows)['total']
        msgs=list(packets(rows,events,aux,dict(confirm=base,linked=new)))
        lines,_=timeline(msgs,rx)
        plain,filled=(at(lines[m]) for m in ('confirm','fill50'))
        journal=Journal(r,events)
        visible=list(visible_events(events,journal))
        ref=stats.reference(r)
        ts,qs=ref
        for i,t in enumerate(GRID):
            n+=1
            q=qs[bisect_right(ts,t)-1]
            a,_=plain(t,q)
            z,pred=filled(t,q)
            if a==z:
                require(pred is None,'unaccounted preview')
                continue
            changed[a+'/'+z]+=1
            phase[q][a+'/'+z]+=1
            if pred is None:
                require(z=='absent','unexpected state')
                continue
            cut=(i+4)*STEP
            require(pred==msgs[i][2] and rx[i]<=t<cut+STEP and a=='uncertain','time')
            options=selected(batches,aux,i,pred)
            require(len(options)==1,'multiple choices')
            stamp=exact(journal.returns[max(u for u,_ in options[0])]['time_s'])
            cause=reason(ref,stamp,cut,rx[i],t,pred)
            gross[f'q{pred}_true_q{q}']+=1
            if z=='wrong':
                why[cause]+=1
                k=bisect_right(ts,t)-1
                errors.append((r['run_id'], k, i, q, cause))
                clues=witnesses(visible,ref,cut,t)
                for k in ('cut_any','cut_server','cut_client','receipt_any','receipt_server','receipt_client'):
                    if k in clues:
                        why[k.replace('receipt','use')]+=1
        require(rx[-1]>=s.STOP,'closing time')
    require(n==len(GRID)*216,'coverage')
    for q,c in enumerate(phase):
        a,z=(checks[m]['grid']['phases'][q] for m in ('confirm','fill50'))
        for k in ('correct','wrong','uncertain','absent'):
            require(sum(v*((pair.split('/')[1]==k)-(pair.split('/')[0]==k)) for pair,v in c.items())
                    ==z.get(k,0)-a.get(k,0),'marginal')
    return dict(n=n,changed=changed,phase=phase,preview=gross,wrong=why,trace=reference['trace'])


def overlap(left,right):
    """Same archived stream, same phase interval, same application instant."""
    def compare(depth,a,b):
        x,y=({r[:depth] for r in rows} for rows in (a,b))
        return dict(single=len(x),bursts=len(y),both=len(x&y),union=len(x|y))
    result={}
    for k in ('all','before','q0','q4'):
        def include(row):
            return k=='all' or (row[4]=='changed_before_cut' if k=='before' else k=='q'+str(row[3]))
        a,b=([r for r in rows if include(r)] for rows in (left,right))
        result[k]={name:compare(n,a,b) for n,name in enumerate(('streams','intervals','instants'),1)}
    return result


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        errors={m:[] for m in b.CONDITIONS}
        results={m:audit(Path(folder),m,errors[m]) for m in b.CONDITIONS}
        dest=b.HERE/'cause116_result.json'
        stats.write('cause116_result',results,[] if dest.exists() else flags)
        stats.write('overlap116_result',overlap(errors['single'],errors['bursts']),flags)
