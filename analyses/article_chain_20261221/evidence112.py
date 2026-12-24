"""Retrospective event availability at 66 r06 transitions. Only aggregates leave memory."""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from itertools import islice
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import transfer111 as x
from transfer111 import NEW, OLD, PAIR, p, s, sha256, sha, pack, require, HERE, read, stats
from opportunity103 import ns
from verify109 import ordered, reconstruct

SOURCES=('GET','POST','auth','flow')


def inputs(root,mode,records):
    """Rebuild the delivered inputs, checking the same commits as transfer111."""
    name=mode[:-3]
    target=read(name+('107_result' if mode in OLD else '111_result'))['trace']
    require(sha(HERE/(mode+'_trace.json'))==target,'archive digest')
    if mode in OLD:
        # Both older generators reset before r06, after 36 r05 streams.
        bench=x.former.prior.bench if mode.endswith('106') else x.former.bench
        raw=islice(bench.streams(stats.data(root),name),36,None)
        for (rec,events,counts),(uid,saved,stamp,rows,pins) in zip(
                raw,x.former.checked(name)[36:],strict=True):
            digest=sha256()
            for _,items in bench.slices(events,bench.DENSE):
                digest.update(pack(items))
            require(rec['run_id']==uid and counts==saved and digest.hexdigest()==stamp,
                    'stream reconstruction')
            yield rec,events,rows,pins
    elif mode=='barrier110':
        for n,(pair,row) in enumerate(zip(ordered(root),read(mode+'_trace')['runs'],strict=True)):
            streams,_,dropped=reconstruct(pair,n)
            lanes=streams['conflict']
            digest=sha256()
            for k,items in enumerate(zip(*(p.b.slices(ev,p.DENSE) for ev in lanes),strict=True)):
                for j,(_,batch) in enumerate(items):
                    digest.update(pack(dict(session=f's{n:011d}',task=p.LANES[j],tick=k+4,
                                            events=batch,final=k==476,sources=p.b.SOURCES)))
            require(row[0]==n and dropped==row[1] and digest.hexdigest()==row[2],'lane binding')
            samples=p.decode(row[4])
            for lane,rec in enumerate(pair):
                yield rec,lanes[lane],[r[:2]+r[2+lane] for r in samples],row[3][lane]
    else:
        for rec,events,_,rows,pins in x.study.archived(root,name):
            yield rec,events,rows,pins


def classify(events,left,right):
    """Keep events by occurrence, ordered by historical receipt (including jitter)."""
    stamps=[]
    kinds=[]
    for e in events:
        start=ns(e['occurred_s'])
        if left<=start<right:
            received=e['received_s']
            source=e['source']
            kind=e['method'] if source=='http' else source
            require(kind in SOURCES and ns(received)>=start and
                    (not stamps or received>=stamps[-1]),'event order')
            stamps.append(received)
            kinds.append(kind)
    return stamps,kinds


def inspect(left,right,events,ends,calls,grid=p.DENSE):
    """At each post-boundary request retain the latest eligible raw observations.

    The last processed cut can precede the deadline and need not have released
    a reply. A held answer must also survive supersession and expiry.
    """
    require(left<right and len(calls)==len(ends)==len(grid),'schedule')
    stamps,kinds=classify(events,left,right)
    deadline=left+s.DUE
    available=[i for i,t in enumerate(ends) if calls[i][0]>left and t<right and t<=deadline]
    require(all(a<b for a,b in zip(ends,ends[1:])),'clock order')
    counts=[bisect_left(stamps,cut) for cut in grid]
    # The batch windows use the original float grid, not rounded decimal times.
    reached=sum(ns(t)<right and ns(t)<=deadline for t in stamps)
    candidates=[]
    for i,(cut,at,_,shift,q) in enumerate(calls):
        require(0<=shift<=2 and i+shift<len(ends) and ends[i+shift]==at and at>=cut,
                'packet clock')
        if cut<=left or at>=right or at>=cut+s.DUE:
            continue
        if any(other[1]<=at for other in calls[i+1:i+3]):
            continue
        candidates.append((at,i,i+shift,q))
    candidates.sort()
    active=[v for v in candidates if v[0]<=deadline]
    first=next((v for v in candidates if v[3]==5),None)
    timely=first is not None and first[0]<=deadline
    final=counts[available[-1]] if available else 0
    held=counts[active[-1][2]] if active else 0
    observed=counts[first[2]] if timely else final
    require(0<=observed<=final<=reached and held<=final,'observation counts')
    out=Counter(n=1,arrived=reached,processed=final,selected=observed,
                no_arrival=int(not reached),no_processed=int(not final),
                no_selected=int(not observed),no_cut=int(not available),
                no_held=int(not active),no_event_at_last_held=int(not held),
                cuts_with_event=sum(counts[i]>0 for i in available))
    if first:
        out['at_first_q5']=counts[first[2]]
        out['at_request']=counts[first[1]]
        out['first_q5_no_event']=int(not counts[first[2]])
        out['obtained_while_waiting']=int(not counts[first[1]] and counts[first[2]]>0)
    out.update(kinds[:observed])
    out['has_GET']=int('GET' in kinds[:observed])
    out['one_event']=int(observed==1)
    out['two_or_more']=int(observed>=2)
    return ('hit' if timely else 'late' if first else 'miss'),out


def schedule(root,mode,records,expected,keys):
    seen=set()
    rows={}
    for rec,events,raw,pins in inputs(root,mode,records):
        uid=rec['run_id']
        require(uid not in seen and uid in records,'identity')
        seen.add(uid)
        log,ends,_=s.timed(raw)
        if 'confirm' not in pins:
            require(mode in OLD[:2],'missing control')
            s.old.replay(log,ends,'repeated',pins['repeated'],selector=x.study.select)
        both={m:s.old.replay(log,ends,m,pins.get(m),selector=x.study.select) for m in PAIR}
        ts,qs=stats.reference(rec)
        for i in range(1,len(qs)):
            if (qs[i-1],qs[i])!=(4,5) or ts[i]>=s.STOP:
                continue
            left=ts[i]
            right=min(ts[i+1],s.STOP) if i+1<len(ts) else s.STOP
            key=(uid,str(left),str(right))
            require(key in keys and key not in rows,'transition')
            rows[key]={}
            for m,steps in both.items():
                status,c=inspect(left,right,events,ends,steps)
                elapsed=x.delay(steps,left,right)
                require(status==('hit' if x.timely(elapsed) else 'miss' if elapsed is None else 'late'),
                        'receiver discrepancy')
                rows[key][m]=status,c
    require(seen==set(records) and set(rows)==set(keys),'coverage')
    for m in PAIR:
        require(sum(entry[m][0]=='hit' for entry in rows.values())==expected[m]['recognized'],
                'published count')
    return rows


def summary(samples):
    result={k:Counter() for k in ('hit','late','miss')}
    for state,c in samples:
        result[state].update(c)
    for c in result.values():
        require(c['selected']==sum(c[k] for k in SOURCES) and
                c['no_selected']+c['one_event']+c['two_or_more']==c['n'],'counts')
    return result


def audit(root):
    records={r['run_id']:r for r in p.runs(root,'r06')}
    spans={}
    for uid,r in records.items():
        ts,qs=stats.reference(r)
        for i in range(1,len(ts)):
            if (qs[i-1],qs[i])==(4,5) and ts[i]<s.STOP:
                right=min(s.STOP,ts[i+1]) if i+1<len(ts) else s.STOP
                spans[uid,str(ts[i]),str(right)]='short' if right-ts[i]<s.DUE else 'long'
    keys=sorted(spans)
    original=read('transfer111_result')
    require(sha256(pack(keys)).hexdigest()==original['order_sha256'] and
            Counter(spans.values())==Counter(short=3,long=63),'intervals')
    saved={}
    for mode in OLD+NEW:
        saved[mode]=schedule(root,mode,records,original['series'][mode],keys)
        print(mode,'verified',flush=True)
    by_length={}
    for length in ('short','long'):
        group=[key for key in keys if spans[key]==length]
        by_method={}
        for m in PAIR:
            by_method[m]=summary(rows[key][m] for rows in saved.values() for key in group)
            hits=Counter(str(sum(rows[key][m][0]=='hit' for rows in saved.values())) for key in group)
            by_method[m]['schedules_with_hit']=hits
        counts=Counter(str(sum(rows[key]['watch5'][1]['processed']>0 for rows in saved.values()))
                       for key in group)
        by_length[length]=dict(schedules_with_event=counts,methods=by_method)
    per_mode={}
    for mode,rows in saved.items():
        per_mode[mode]={}
        for length in by_length:
            subset=[rows[k]['watch5'] for k in keys if spans[k]==length]
            c=Counter()
            for state,entry in subset:
                c[state]+=1
                c['no_arrival']+=entry['no_arrival']
                c['no_processed']+=entry['no_processed']
                c['no_selected']+=entry['no_selected']
            per_mode[mode][length]=c
    short={}
    for i,k in enumerate(keys):
        if spans[k]=='short':
            short[str(i)]={m:[rows[k]['watch5'][0],*(rows[k]['watch5'][1][field] for field in
                            ('arrived','processed','cuts_with_event','selected',*SOURCES))]
                           for m,rows in saved.items()}
    for m in PAIR:
        got=sum((v['methods'][m]['schedules_with_hit'] for v in by_length.values()),Counter())
        require(dict(got)==original['count_by_schedules'][m],'published histogram')
    return dict(order_sha256=original['order_sha256'],by_length=by_length,watch5=per_mode,
                short_fields=['outcome','arrived','processed','cuts_with_event','selected',*SOURCES],
                short_watch5=short)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=audit(Path(folder))
    stats.write('evidence112_result',result,flags)
