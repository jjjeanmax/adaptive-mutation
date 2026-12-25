"""Passive temporal consistency checks on two synchronous return streams.

No scenario, client role names, phase or action labels are used as predictors.
Only aggregate diagnostics leave this routine. No code from an archive is run.
"""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import sys
import tarfile

from clock132 import SCHEDULES, read as earlier
from ownership108 import ARCHIVES, ACTORS, FIELDS, direct, compatibility, runs, check

HERE=Path(__file__).resolve().parent
NS=10**9
MS=10**6
RULES={'order':(0,0),'duration':(1,0),'nested':(2,0),
       'nested_1us':(2,1000),'nested_100us':(2,100000),'nested_1ms':(2,MS)}
HORIZONS={'r04':18,'r05':24,'r06':24}
FIELDS_OUT=('n','ambiguous','ambiguous_by_horizon','ambiguous_at_registration',
            'resolved_extra','resolved_extra_by_horizon','resolved_at_registration',
            'resolved_after_horizon','resolved_extra_reads','reads','ambiguous_reads',
            'ambiguous_reads_by_horizon','resolved_extra_reads_by_horizon')


def seconds(value):
    return Decimal(str(value))*NS


def duration(value):
    d=Decimal(str(value))*MS
    check(d.is_finite() and d>=0,'invalid duration')
    return d


def prepare(events,clients):
    timeline=[]
    for i,e in events.items():
        h,s=seconds(e['occurred_s']),seconds(e['received_s'])
        check(0<=h<=s,'invalid service time')
        timeline.append((s,i,None,e['status'],duration(e['latency_ms']),h))
    for c in clients:
        check(c['actor'] in ACTORS and c['status']!=0,'unmatched client')
        timeline.append((seconds(c['time_s']),None,c['actor'],c['status'],
                         duration(c['latency_ms']),None))
    timeline.sort(key=lambda t:t[0])
    check(all(a[0]<b[0] for a,b in zip(timeline,timeline[1:])),'clock ties')
    return timeline


def assign(timeline,level,slack):
    """First time a role is unique in every feasible history of a prefix."""
    check(level in (0,1,2) and slack>=0,'variant')
    previous={k:0 for k in ACTORS}
    options=[({}, {})]
    observed={}
    resolved={}
    for t,i,client,status,d,h in timeline:
        if i is not None:
            check(i not in observed,'duplicate service row')
            observed[i]=(status,d,t-h)
            options=[({**busy,k:i},{**roles,i:k})
                     for busy,roles in options for k in ACTORS if k not in busy and
                     (level<2 or previous[k]+d<=h+slack)]
        else:
            def fits(event):
                code,z,gap=observed[event]
                return (code==status and (not level or z<=d+slack)
                        and (level<2 or (z+gap<=d+slack and previous[client]+d<=t+slack)))
            options=[({k:v for k,v in busy.items() if k!=client},roles)
                     for busy,roles in options if client in busy and fits(busy[client])]
            previous[client]=t
        check(options,'inconsistent chronology')
        for idx in options[0][1]:
            if idx not in resolved:
                labels={roles[idx] for _,roles in options}
                if len(labels)==1:
                    resolved[idx]=(labels.pop(),t)
        if not options[0][0]:
            check(all(not pending for pending,_ in options),'inconsistent closure')
            for idx in options[0][1]:
                resolved.setdefault(idx,('ambiguous',None))
            options=[({}, {})]
    check(not options[0][0] and resolved.keys()==observed.keys(),'incomplete block')
    return resolved


def count(events,limit,prior,links):
    c=Counter()
    for i,e in events.items():
        at=seconds(e['received_s'])
        if at>=limit:
            continue
        role,when=links[i]
        before,first=prior[i]
        check(first is None or (role==before and when is not None and when<=first),
              'timing changed a resolved role')
        ambiguous=when is None
        late=not ambiguous and when>=limit
        censored=ambiguous or late
        extra=first is None and not ambiguous
        early=(first is None or first>=limit) and not censored
        read=e['method']=='GET' and e['status']==200
        c.update(n=1,ambiguous=int(ambiguous),ambiguous_by_horizon=int(censored),
                 ambiguous_at_registration=int(when!=at),resolved_extra=int(extra),
                 resolved_at_registration=int(when==at),resolved_after_horizon=int(late),
                 resolved_extra_by_horizon=int(early),reads=int(read),
                 ambiguous_reads=int(ambiguous and read),resolved_extra_reads=int(extra and read),
                 ambiguous_reads_by_horizon=int(read and censored),
                 resolved_extra_reads_by_horizon=int(early and read))
    return c


def pair_count(events,limit,links):
    groups={}
    for i,e in events.items():
        k,t=links[i]
        if (seconds(e['received_s'])>=limit or t is None or t>=limit
                or e['method']!='GET' or e['status']!=200 or e['target']=='registry'):
            continue
        key=tuple(e[v] for v in ('target','path','method','status','bytes'))
        groups.setdefault(key,Counter())[k]+=1
    return sum(min(v[a] for a in ACTORS) for v in groups.values())


def early(events,limit,links,returns):
    # The first later return from that actor is this call's return under
    # the synchronous-client assumption. No timing is extrapolated.
    ready={}
    for i,e in events.items():
        k,t=links[i]
        at=seconds(e['received_s'])
        if t is not None and t<limit:
            timestamps=returns[k]
            ix=bisect_right(timestamps,at)
            check(ix<len(timestamps),'missing paired return')
            if t<timestamps[ix]:
                ready[i]=e
    return len(ready),pair_count(ready,limit,links)


def inspect(record,limit):
    check(record['clock']=='common_monotonic_in_one_process'
          and seconds(record['observation_end_s'])==limit,'time basis')
    clients=record['clients']
    events=direct(record)
    check(all(set(c)==FIELDS['clients'] for c in clients) and
          all(set(e)==FIELDS['http'] for e in events.values()),'schema drift')
    timeline=prepare(events,clients)
    check(len(events)==len(clients),'unpaired row')
    prior=assign(timeline,*RULES['order'])
    returns={k:sorted(seconds(c['time_s']) for c in clients if c['actor']==k)
             for k in ACTORS}
    external=compatibility(events,clients)
    check(prior=={i:(r,seconds(t) if t is not None else None)
                  for i,(r,t) in external.items()},'order baseline')
    out={}
    for key,args in RULES.items():
        result=prior if key=='order' else assign(timeline,*args)
        if key=='nested':
            strongest=result
        if key not in ('order','nested','duration'):
            check(all(t is None or (strongest[i][0]==r and strongest[i][1]<=t)
                      for i,(r,t) in result.items()),'nonmonotone relaxation')
        numbers=count(events,limit,prior,result)
        numbers['paired_reads']=pair_count(events,limit,result)
        numbers['before_own_return'],numbers['paired_before_own_return']=early(
            events,limit,result,returns)
        numbers['runs_improved']=int(numbers['resolved_extra_by_horizon']>0)
        out[key]=numbers
    return out,len(events)


def audit(folder):
    result={}
    for key,seconds_limit in HORIZONS.items():
        if key=='r04':
            file,pin=SCHEDULES[key][:2]
            rows=earlier(folder,key)
        else:
            file,pin=ARCHIVES[key][:2]
            rows=runs(folder,key)
        with tarfile.open(folder/file,'r:gz') as archive:
            items=[entry for entry in archive if entry.isfile()
                   and entry.name.endswith('/source_snapshot/testbed.py')]
            check(len(items)==1,'source snapshot')
            source=sha256(archive.extractfile(items[0]).read()).hexdigest()
        sums={rule:Counter() for rule in RULES}
        total=0
        for row in rows:
            values,n=inspect(row,seconds_limit*NS)
            total+=n
            for name,v in values.items():
                sums[name].update(v)
        result[key]=dict(archive=pin,source=source,horizon_s=seconds_limit,
                         runs=len(rows),all_direct=total,excluded=total-sums['order']['n'],
                         results=sums)
        for label in ('order','duration','nested','nested_1us','nested_100us','nested_1ms'):
            r=sums[label]
            print(key,label,*(r[k] for k in ('n','ambiguous_by_horizon','ambiguous',
                  'resolved_extra_reads_by_horizon','resolved_at_registration','paired_reads')),
                  flush=True)
    return result


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    check(flags in ([],['--write']),'flags')
    data=audit(Path(folder))
    path=HERE/'bounds135_result.json'
    if flags:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        check(data==json.loads(path.read_bytes()),'reproduction')
