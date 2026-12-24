"""Audit at which reference interval the *last supporting* observation was made."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import Decimal,localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from join115 import Journal, selected, assess, frozen, stats, read, require, b, s


def exact(t):
    return Decimal(str(t))*1_000_000_000


def witnesses(visible,ref,cut,receipt):
    """Retrospective origin only. Calls were already sealed at this point."""
    ts,_=ref
    phase_start=ts[bisect_right(ts,receipt)-1]
    latest={}
    for when,at,source in visible:
        if when>=phase_start and at<receipt:
            latest[source]=min(latest.get(source,receipt),at)
    return {f'{k}_{name}' for k,t in [('cut',cut),('receipt',receipt)]
            for name in ('any','direct','agent_direct','auth_or_flow','client','agent_client','server')
            if any(at<t and (name=='any' or key==name or name=='direct' and key=='agent_direct'
                             or name=='client' and key=='agent_client'
                             or name=='server' and key not in ('agent_client','client'))
                   for key,at in latest.items())}


def visible_events(events,journal):
    for t,c in journal.returns.items():
        yield exact(c['time_s']),t+50_000_000,'agent_client' if c['actor']=='agent' else 'client'
    for e in events:
        source='auth_or_flow'
        if e['source']=='http':
            idx,orig=journal.http[round(e['occurred_s']*1e9)]
            if orig['target']=='peer':
                source='internal'
            else:
                source='agent_direct' if journal.roles[idx][0]=='agent' else 'direct'
        yield exact(e['occurred_s']),exact(e['received_s']),source


def classify(ref,when,cut,receipt,reply):
    ts,qs=ref
    require(0<=when<cut<=receipt<s.STOP,'time order')
    start=bisect_right(ts,when)-1
    k=bisect_left(ts,cut)-1
    j=bisect_right(ts,receipt)-1
    require(0<=start<=k<=j,'reference time')
    if qs[j]==reply:
        return 'correct'
    if qs[k]==reply:
        return 'changed_in_delivery'
    if qs[start]==reply:
        return 'changed_before_cut'
    return 'different_already'


def audit(folder,mode):
    name=mode+'115_trace'
    pin=b.sha(b.HERE/(name+'.json'))
    data=read(name)
    known=read(mode+'115_result')
    require(known['trace']==pin,'trace binding')
    counts=Counter()
    for r,events,batches,aux,base,new in frozen(folder,mode,data):
        ref=stats.reference(r)
        journal=Journal(r,events)
        visible=list(visible_events(events,journal))
        counts['streams']+=1
        for i,(before,after) in enumerate(zip(base,new,strict=True)):
            if before==after:
                continue
            cut,at,_,off,q=after
            require(off==0 and at<before[1] and q in (2,3),'advance')
            options=selected(batches,aux,i,q)
            require(len(options)==1,'several client sequences')
            c,_=assess(journal,options,q,cut)
            end=max(t for t,u in options[0])
            event=max(u for t,u in options[0])
            ref_q=ref[1][bisect_right(ref[0],at)-1]
            role=journal.returns[end]['actor']
            counts['n']+=1
            for source,t in [('http',exact(journal.http[event][1]['occurred_s'])),
                             ('client',exact(journal.returns[end]['time_s']))]:
                tag=classify(ref,t,cut,at,q)
                counts[f'{source}_{tag}']+=1
            if tag!='correct':
                counts.update('wrong_'+v for v in witnesses(visible,ref,cut,at))
                counts.update(tag+'_'+v for v in witnesses(visible,ref,cut,at))
                counts[f'wrong_{role}']+=1
                counts[f'wrong_q{q}_actual_q{ref_q}']+=1
                counts['wrong_unique']+=c['all_unique']
                counts['wrong']+=1
            else:
                counts['right_'+role]+=1
    changes=known['comparisons']['confirm']['edits']
    require(counts['n']==changes['total'] and counts['streams']==216 and
            counts['wrong']==changes['held_wrong'] and counts['client_correct']==changes['held_right'],
            'reconciliation')
    return dict(trace=pin,counts=counts)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        data={m:audit(Path(folder),m) for m in b.CONDITIONS}
        stats.write('lag115_result',data,flags)
