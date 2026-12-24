"""Retrospective timing of strict matches after issuance. No relabelling of responses."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from bound117 import Archive,links,records,ns,m,read,s,stats,packets,require,selector
from lag115 import exact


def intervals(ts,stamp,cut,receipt):
    i,j,k=bisect_right(ts,stamp)-1,bisect_left(ts,cut)-1,bisect_right(ts,receipt)-1
    require(0<=i<=j<=k and stamp<cut<=receipt,'clock')
    return i,j,k


def assess(ref,stamp,cut,receipt,pred):
    ts,qs=ref
    i,j,k=intervals(ts,stamp,cut,receipt)
    return ('right' if qs[j]==pred else 'earlier' if qs[i]==pred else 'other',
            'outside' if receipt>=s.STOP else 'right' if qs[k]==pred else
            'changed' if qs[j]==pred else 'already_wrong',qs[j])


def audit(folder,mode):
    trace=read(mode+'117_trace')
    prev=read(mode+'117_bound')
    require(trace['mode']==mode and prev['trace']==m.sha(m.HERE/(mode+'117_trace.json')),'trace')
    result={'strict':Counter(),'entry':Counter(),'remaining':Counter()}
    for n,(stream,saved) in enumerate(zip(m.streams(folder,mode),trace['runs'],strict=True)):
        r,events,scope,aux=stream
        uid,counts,pin,raw,pins=saved
        batches=[batch for _,batch in m.slices(events,m.GRID)]
        require(uid==r['run_id'] and counts==scope and packets(n,batches,aux)==pin,'identity')
        rows=s.p.decode(raw)
        log,rx,_=s.timed([z[:6] for z in rows])
        choose=selector(batches,aux,rows)
        a,z=(s.old.replay(log,rx,k,pins[k],selector=choose) for k in ('confirm','pair'))
        sequence=[]
        unique={}
        for i,(before,after) in enumerate(zip(a[:-1],z[:-1],strict=True)):
            cut=before[0]
            lo=max(0,i-6)
            obs=list(records(dict(e,occurred_ns=ns(e['occurred_s']))
                             for batch in batches[lo:i+1] for e in batch))
            client=[c[1:] for group in aux[lo:i+1] for c in group['regular']]
            items=[chain for chain,eq,valid in links(obs,client,cut) if valid]
            for chain in items:
                unique.setdefault(chain,cut)
            if before!=after and items:
                q=after[-1]
                require(all(x[0]==q for x in items),'conflicting evidence')
                entry=not any(q in row[2:4] for row in rows[max(0,i-10):i])
                sequence.append((items,cut,after[1],q,entry))
        # Join the raw journal only after the two sets of requests have been selected.
        ref=stats.reference(r)
        archive=Archive(r,events)
        for chain,cut in unique.items():
            flags=archive.verify(chain,cut)
            if 'wrong_forwarding' in flags or 'wrong_return' in flags:
                result['remaining'].update(flags)
                result['remaining']['chains']+=1
                result['remaining']['q'+str(chain[0])]+=1
        returns={ns(c['time_s']):exact(c['time_s']) for c in r['clients']}
        seen={'entry':set(),'strict':set()}
        for items,cut,receipt,q,entry in sequence:
            latest=max(items,key=lambda x:x[3])
            stamp=exact(archive.raw[archive.ids[latest[3]]]['occurred_s'])
            group,arrival,truth=assess(ref,stamp,cut,receipt,q)
            i,j,k=intervals(ref[0],stamp,cut,receipt)
            u=intervals(ref[0],returns[latest[4]],cut,receipt)[0]
            for name in (('strict','entry') if entry else ('strict',)):
                c=result[name]
                c['n']+=1
                c['at_request_'+group]+=1
                c['at_receipt_'+arrival]+=1
                c['q'+str(q)+'_actual_q'+str(truth)]+=1
                c['multiple']+=len(items)>1
                c[f'changes_before_request_{j-i}']+=1
                c[f'changes_during_delivery_{k-j}']+=1
                c[f'changes_after_return_before_request_{j-u}']+=1
                c['match_at_return']+=ref[1][u]==q
                if group=='earlier':
                    c[f'earlier_changes_{j-i}']+=1
                    seen[name].add((i,j))
        for name,pairs in seen.items():
            result[name]['distinct_earlier_interval_pairs']+=len(pairs)
    require(result['remaining']['chains']==prev['provenance']['unique']['inconsistent'],'mismatch')
    for key in ('entry','strict'):
        require(result[key]['n']==prev['provenance']['unique' if key=='strict' else key]['advances'],
                'acceleration count')
    return result


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        stats.write('lag117_result',{mode:audit(Path(folder),mode) for mode in m.CONDITIONS},flags)
