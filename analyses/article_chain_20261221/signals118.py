"""Audit new evidence at the old 117 cuts, with anonymous features frozen before joining labels."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from bound117 import links,records,ns,m,read,s,stats,packets,require,selector
from latency117 import roles
from lag115 import exact

MS=1_000_000


def features(chain,events,clients,cut):
    """Only anonymous observations that have arrived, strictly after the last return by origin."""
    q,a,f,h,u=chain
    record={ns(e['occurred_s']):e for e in events}
    lane={t:w for _,t,w,_ in clients}[u]
    original=record[h]
    service=original['local_ref'][0]
    prior_services={record[a]['local_ref'][0],service}
    require(q in (4,5) and h<=u<cut and
            all(exact(e['received_s'])<cut for e in events)
            and all(t+50*MS==at<cut for at,t,_,_ in clients),'prefix')
    out=set()
    for e in events:
        if ns(e['occurred_s'])<=u:
            continue
        out.add('post')
        out.add(e['source'])
        if e['source']=='http':
            if e['method']!=original['method']:
                out.add('changed_method')
            if e['status']!=original['status']:
                out.add('changed_status')
            if e['local_ref'][0]==service:
                out.add('same_service')
            if e['local_ref'][0] not in prior_services:
                out.add('outside_pair')
            if e['local_ref']!=original['local_ref']:
                out.add('changed_object')
    for _,t,w,z in clients:
        if t<=u:
            continue
        out.update(('post','client','same_lane' if w==lane else 'other_lane'))
        if w==lane and z!=original['status']:
            out.add('same_lane_changed_status')
    if 'post' not in out:
        out.add('silence')
    if 'same_lane' not in out:
        out.add('no_same_lane')
    return out


def select(rows,pins,batches,aux):
    """Compare both measured pair and confirm decisions before selecting the strict subset."""
    log,rx,_=s.timed([z[:6] for z in rows])
    choose=selector(batches,aux,rows)
    base,fast=(s.old.replay(log,rx,k,pins[k],selector=choose) for k in ('confirm','pair'))
    cases=[]
    for i,(before,after) in enumerate(zip(base,fast,strict=True)):
        if before==after:
            continue
        cut,at,_,off,q=after
        require(i<476 and cut==before[0] and off==0 and at<before[1],'acceleration')
        lo=max(0,i-6)
        es=[e for group in batches[lo:i+1] for e in group if ns(e['occurred_s'])>=cut-6*s.STEP]
        cs=[c for part in aux[lo:i+1] for c in part['regular'] if c[1]>=cut-6*s.STEP]
        obs=list(records(dict(e,occurred_ns=ns(e['occurred_s'])) for e in es))
        valid=[x for x,_,keep in links(obs,[c[1:] for c in cs],cut) if keep]
        if not valid:
            continue
        last=max(valid,key=lambda x:x[3])
        require(all(x[0]==q for x in valid),'ambiguous support')
        tags=features(last,es,cs,cut)
        cases.append((cut,at,last,tags))
    return cases


def archive(r,events):
    labels,times=roles(r)
    arrivals={ns(e['occurred_s']):exact(e['received_s']) for e in events}
    source={ns(e['occurred_s']):exact(e['occurred_s']) for e in r['events']}
    clients={ns(c['time_s']):exact(c['time_s']) for c in r['clients']}
    require(len(arrivals)==len(events) and len(source)==len(r['events'])
            and len(clients)==len(r['clients']),'timestamp collision')
    out=[]
    for e in r['events']:
        t=ns(e['occurred_s'])
        kind=e['source']
        tag=labels[kind,t] if kind=='http' else kind
        out.append((source[t],arrivals.get(t),tag,None))
    for t,born in clients.items():
        out.append((born,t+50*MS,labels['client',t],min(times[t])))
    return source,clients,labels,out


def marks(events,left,cut,receipt):
    """Existence counts, not event counts. Never inspect records originating at/after cut."""
    observed=set()
    raw=set()
    late=set()
    lost=set()
    while_processing=set()
    prior=False
    for born,at,tag,first in events:
        if born>=cut:
            continue
        if born<left:
            prior |= at is not None and left<=at<cut
            continue
        raw.add(tag)
        if at is None:
            lost.add(tag)
        elif at>=cut:
            late.add(tag)
            if at<receipt:
                while_processing.add(tag)
        else:
            observed.add(tag)
            if first is not None and first<left:
                observed.add('possibly_previous_return')
    flags=set()
    if prior:
        flags.add('prior_arrival')
    if not observed:
        flags.add('none')
        if prior:
            flags.add('prior_only')
        if not raw:
            flags.add('none_in_archive')
        elif late and lost:
            flags.add('both_missing')
        elif late:
            flags.add('delayed_only')
        else:
            flags.add('lost_only')
        if while_processing:
            flags.add('arrived_while_processing')
    for level,items in (('',observed),('raw_',raw)):
        flags.update(level+x for x in items)
        if items:
            flags.add(level+'any')
        agent=bool(items&{'direct_agent','client_agent'})
        routine=bool(items&{'direct_legit','client_legit'})
        if agent:
            flags.add(level+'agent')
        if routine:
            flags.add(level+'routine')
        if not agent:
            flags.add(level+'no_agent')
            if 'direct_ambiguous' not in items:
                flags.add(level+'none_even_if_ambiguous')
            if routine:
                flags.add(level+'routine_no_agent')
            elif items:
                flags.add(level+'unattributed_only')
    return flags


def outcome(ref,stamp,returned,cut,at,q):
    ts,qs=ref
    i,j,k=bisect_right(ts,returned)-1,bisect_left(ts,cut)-1,bisect_right(ts,at)-1
    require(stamp<=returned<cut<=at<s.STOP and 0<=i<=j<=k and
            ts[i]<=stamp and qs[i]==q and j-i in (0,1),'reference chronology')
    return i,j,k,qs[j]


def collisions(groups):
    """Same q and same binary post-return observations. Keep-or-abstain oracle only."""
    out=Counter()
    for row in groups.values():
        right,wrong=row['right'],row['wrong']
        out['groups']+=1
        out['right']+=right
        out['wrong']+=wrong
        out['min_unweighted_mistakes']+=min(right,wrong)
        if right and wrong:
            out.update(mixed=1,right_mixed=right,wrong_mixed=wrong)
        elif wrong:
            out['removable_if_keep_all_right']+=wrong
    require(out['wrong']==out['removable_if_keep_all_right']+out['wrong_mixed'],'collisions')
    return out


def audit(root,mode):
    trace=read(mode+'117_trace')
    pin=m.sha(m.HERE/(mode+'117_trace.json'))
    earlier=read('lag117_result')[mode]['strict']
    require(trace['mode']==mode and pin==read(mode+'117_bound')['trace'],'trace')
    observed=defaultdict(Counter)
    fresh=defaultdict(Counter)
    events_by_edge=defaultdict(Counter)
    decision=Counter()
    errors=set()
    transitions=set()
    direct=set()
    anonymous=defaultdict(Counter)
    for n,(stream,saved) in enumerate(zip(m.streams(root,mode),trace['runs'],strict=True)):
        r,events,scope,aux=stream
        uid,counts,stamp,raw,pins=saved
        batches=[group for _,group in m.slices(events,m.GRID)]
        require(uid==r['run_id'] and counts==scope and packets(n,batches,aux)==stamp,'input digest')
        cases=select(s.p.decode(raw),pins,batches,aux)
        decision['streams']+=1
        if not cases:
            continue
        # The reference and original records enter only after the prefix features are fixed.
        ref=stats.reference(r)
        http,client,labels,archive_rows=archive(r,events)
        first=set()
        decision['streams_with_advances']+=1
        for cut,at,chain,tags in cases:
            q,_,_,h,u=chain
            require(labels['http',h]==('direct_'+labels['client',u][7:]),'original attribution')
            i,j,k,actual=outcome(ref,http[h],client[u],cut,at,q)
            wrong=actual!=q
            side='wrong' if wrong else 'right'
            decision[side]+=1
            anonymous[q,frozenset(tags)][side]+=1
            decision['changed_in_delivery']+=j!=k
            decision['agent_line']+=labels['client',u]=='client_agent'
            for name in (side,f'q{q}_'+side):
                observed[name].update(tags)
                observed[name]['n']+=1
            if not wrong:
                continue
            edge=f'q{q}_to_q{actual}'
            new=marks(archive_rows,ref[0][j],cut,at)
            errors.add((uid,cut))
            transitions.add((uid,i,j))
            if 'agent' in new:
                direct.add((uid,cut))
            if 'any' in new:
                require('post' in tags,'new record absent from prefix')
            keys=['all',edge]
            if j not in first:
                keys.append('first_per_transition')
                first.add(j)
            for key in keys:
                fresh[key].update(new)
                fresh[key]['n']+=1
            events_by_edge[edge].update(tags)
            events_by_edge[edge]['n']+=1
    require(decision['streams']==216 and decision['right']==earlier['at_request_right']
            and decision['wrong']==earlier['at_request_earlier']==len(errors)
            and decision['changed_in_delivery']==earlier['changes_during_delivery_1']
            and len(transitions)==earlier['distinct_earlier_interval_pairs']
            and decision['right']+decision['wrong']==earlier['n']==decision['agent_line'],
            'strict roster drift')
    return dict(trace=pin,counts=decision,visible=observed,visible_by_edge=events_by_edge,
                collisions=collisions(anonymous),new_interval=fresh),errors,transitions,direct


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output={}
        prev=prev_edges=prev_direct=None
        for mode in m.CONDITIONS:
            output[mode],errors,edges,direct=audit(Path(folder),mode)
            if prev is not None:
                output['overlap']=dict(same_error_cuts=len(prev&errors),same_transitions=len(prev_edges&edges),
                                       same_with_agent=len(prev_direct&direct),
                                       distinct_error_cuts=len(prev|errors),distinct_transitions=len(prev_edges|edges))
            prev,prev_edges,prev_direct=errors,edges,direct
        stats.write('signals118_result',output,flags)
