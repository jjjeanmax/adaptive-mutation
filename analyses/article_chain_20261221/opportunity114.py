"""Passive input opportunities for continuity's q2 receipt errors on bursts113."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import failures113 as f
from failures113 import s, stats, read, require, ns, replay, rows_for
from score112 import sha, HERE

MODE='bursts113'
RULE='continuity'
CELL=('slower_agent',2,100)
LABEL='/'.join(map(str,CELL))
CHANNELS=('any','auth','flow','direct','agent_direct','routine_direct',
          'peer','auth_flow_or_direct','auth_or_agent_direct')


def observations(record,events,journal):
    """Use service and return logs only for this retrospective attribution."""
    received={ns(e['occurred_s']):ns(e['received_s']) for e in events}
    direct={t:(at,role) for t,at,role in journal}
    source=record['events']
    require(len(received)==len(events) and len(direct)==len(journal)
            and len({ns(e['occurred_s']) for e in source})==len(source),'ambiguous join')
    entries=[]
    for e in source:
        t=ns(e['occurred_s'])
        at=received.get(t)
        kind=e['source']
        require(at is None or t<=ns(e['received_s'])<=at,'receipt order')
        tags={'any'}
        if kind in ('auth','flow'):
            tags.add(kind)
        elif t in direct:
            target,role=direct[t]
            require(at==target and kind=='http','direct identity')
            tags.add('direct')
            if role in ('legit','agent'):
                tags.add(('routine' if role=='legit' else role)+'_direct')
        else:
            require(kind=='http' and e['target']=='peer','indirect witness')
            tags.add('peer')
        if tags & {'direct','auth','flow'}:
            tags.add('auth_flow_or_direct')
        if tags & {'agent_direct','auth'}:
            tags.add('auth_or_agent_direct')
        entries.append((t,at,tags))
    require(sum(at is not None for t,at,tags in entries)==len(events),'unmatched input')
    return entries


def limits(cut,used,receipt,right,ends):
    """Last fully processed prefix and one/two next scheduled prefixes.

    250 ms is inclusive for scoring, unlike the phase and horizon endpoints.
    A later prefix is an opportunity, not an actual response to this request.
    """
    deadline=cut+s.DUE
    require(used%s.STEP==0 and used>=cut and used<=receipt<right and receipt<=deadline,'timing')
    i=used//s.STEP-4
    require(0<=i<len(ends) and ends[i]==receipt,'clock mismatch')
    k=i
    while k+1<len(ends) and ends[k+1]<=deadline and ends[k+1]<right:
        k+=1
    return dict(used=used,receipt=receipt,deadline=deadline,right=right,
                original_window=min(cut+2*s.STEP,used+(k-i)*s.STEP),
                next1=used+min(1,k-i)*s.STEP,next2=used+min(2,k-i)*s.STEP,
                processed=used+(k-i)*s.STEP)


def opportunity(records,clock):
    """Classify a single source. No arrival means none in the allowed interval."""
    observed=[at for t,at in records if at is not None]
    earliest=min(observed,default=None)
    def before(boundary):
        return earliest is not None and earliest<boundary
    def in_time(t):
        return t<=clock['deadline'] and t<clock['right']
    timely=earliest is not None and in_time(earliest)
    state=Counter(n=1)
    for k in ('used','receipt','next1','next2','original_window','processed'):
        state[k]=int(before(clock[k]))
    state['continuous']=int(timely)
    state['more_on_grid']=int(any(clock['used']<=at<clock['processed'] for at in observed))
    state['new_on_grid']=state['processed']-state['used']
    state['already_in_transit']=int(not state['used'] and state['receipt'])
    state['arrival_after_last_cut']=int(timely and not state['processed'])
    if not timely:
        available=[at for t,at in records if in_time(t)]
        if not available:
            state['no_occurrence']=1
        elif all(at is None for at in available):
            state['all_dropped']=1
        else:
            state['delivered_late']=1
    require(state['used']<=state['next1']<=state['next2']<=state['processed']<=state['continuous']
            and state['used']<=state['original_window']<=state['processed']
            and state['used']<=state['receipt']<=state['continuous'],'opportunity order')
    return state


def table():
    return dict(requests=Counter(),channels={kind:Counter() for kind in CHANNELS},
                observed=Counter(),processed=Counter(),continuous=Counter())


def account(out,entry,clock,phase,role,q,off):
    out['requests'].update(['n','from_q'+str(phase),'as_q'+str(q),role,'offset_'+str(off)])
    out['requests']['no_more_cuts']+=int(clock['processed']==clock['used'])
    out['requests']['phase_limits']+=int(clock['right']<=clock['deadline'])
    for k,row in entry.items():
        out['channels'][k].update(row)
    for tag,when in [('observed','used'),('processed','processed'),('continuous','continuous')]:
        combination=[k for k in ('auth','flow','direct') if entry[k][when]]
        out[tag]['+'.join(combination) or 'none']+=1


def audit(root):
    base=read('new113_result')[MODE]
    require(sha(HERE/(MODE+'_trace.json'))==base['trace'],'trace digest')
    expected=read('attribution113_result')[RULE][LABEL]['receipt']
    check={LABEL:dict(receipt=Counter(),request=Counter())}
    groups={k:table() for k in ('all','crossed','same','no_direct','no_event')}
    streams=set()
    affected=set()
    intervals=set()
    for rec,events,rows,pins in rows_for(root,MODE):
        uid=rec['run_id']
        require(uid not in streams,'duplicate')
        streams.add(uid)
        if rec['profile']!=CELL[0]:
            continue
        calls=replay(MODE,events,rows,pins)[RULE]
        _,ends,_=s.timed(rows)
        ts,qs=stats.reference(rec)
        journal=f.witnesses(rec,events)
        f.collect(check,{CELL},rec,events,calls,rows,journal)
        source=observations(rec,events,journal)
        for i in range(CELL[2]//50,len(calls),4):
            cut,at,_,off,q=calls[i]
            if at>=s.STOP or q in (2,6):
                continue
            j=bisect_right(ts,at)-1
            if qs[j]!=2:
                continue
            a=bisect_left(ts,cut)-1
            left=ts[j]
            right=min(ts[j+1],s.STOP) if j+1<len(ts) else s.STOP
            used=cut+off*s.STEP
            window=limits(cut,used,at,right,ends)
            role=f.role_cell(journal,left,right,used)
            affected.add(uid)
            intervals.add((uid,j))
            current=[r for r in source if left<=r[0]<right]
            entry={kind:opportunity([(t,r) for t,r,tags in current if kind in tags],window)
                   for kind in CHANNELS}
            require(bool(entry['direct']['used'])==(role!='no_direct'),'direct inputs')
            names=['all','crossed' if a!=j else 'same']
            if role=='no_direct':
                names.append('no_direct')
            if not entry['any']['used']:
                names.append('no_event')
            for name in names:
                account(groups[name],entry,window,qs[a],role,q,off)
    actual=check[LABEL]['receipt']
    require(len(streams)==216 and all(actual[k]==n for k,n in expected.items()
            if k not in ('excess_wrong','need_hits')),'archived attribution')
    main=groups['all']
    require(main['requests']['n']==expected['wrong']==90 and
            groups['crossed']['requests']['n']==expected['wrong_crossed'] and
            main['channels']['any']['used']==expected['wrong_observed'] and
            groups['no_direct']['requests']['n']==expected['wrong_direct_no_direct'],
            'selected rows')
    for role in ('agent','agent_and_routine','only_routine','ambiguous','no_direct'):
        require(main['requests'][role]==expected.get('wrong_direct_'+role,0),'actor count')
    for group in groups.values():
        for c in group['channels'].values():
            require(c['continuous']+c['no_occurrence']+c['all_dropped']+c['delivered_late']==c['n'],
                    'accounting')
    return dict(trace=base['trace'],cell=LABEL,streams=len(affected),intervals=len(intervals),
                receipt=expected,groups=groups)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=audit(Path(folder))
    stats.write('opportunity114_result',result,flags)
    print(result['groups']['all']['requests'])
