"""Open labels only after forecasting. No measured latency of a network deployment."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json

import ownership108 as ref
from calibration369 import require

HERE=Path(__file__).resolve().parent


def damage(events,clients):
    # Reconstruct the first time a lane is forced using the two damaged logs.
    seq=[(e['received_s'],i,None) for i,e in events.items()]
    seq.extend((e['time_s'],None,e) for e in clients)
    seq.sort(key=lambda t:t[0])
    counts=[0,0]
    choices=[({}, {})]
    resolved={}
    for stamp,i,c in seq:
        h=int(i is None)
        code=c['status'] if h else events[i]['status']
        if counts[h]%32<4:
            code=None
        counts[h]+=1
        if not h:
            choices=[({**p,k:(i,code)},{**s,i:k})
                     for p,s in choices for k in ref.ACTORS if k not in p]
        else:
            k=c['actor']
            choices=[({v:z for v,z in p.items() if v!=k},s)
                     for p,s in choices if k in p and
                     (p[k][1] is None or code is None or p[k][1]==code)]
        require(0<len(choices)<=65536)
        for j in choices[0][1]:
            if j not in resolved and len({s[j] for _,s in choices})==1:
                resolved[j]=(choices[0][1][j],stamp)
        if not choices[0][0]:
            choices=[({}, {})]
    return resolved


def block(raw,rec,out,arms):
    events=ref.direct(raw)
    clients=raw['clients']
    clean=ref.compatibility(events,clients)
    worn=damage(events,clients)
    truth=raw['truth']
    stamps=[v['time_s'] for v in truth]
    horizon=raw['observation_end_s']
    returns=[[e['time_s'] for e in clients if e['actor']==role] for role in ref.ACTORS]
    require(stamps==sorted(set(stamps)))
    lost=set()
    calls={}
    prior=[None,None]
    checked=0
    counts=Counter(records=1)
    groups=defaultdict(lambda:defaultdict(Counter))
    for i,forecasts in out.items():
        e=events[i]
        t=e['received_s']
        who,when=clean[i]
        z=bisect_right(stamps,t)-1
        require(z>=0)
        if who not in ref.ACTORS:
            counts['unbound']+=1
            require(i not in worn)
            lost.add(z)
            continue
        lane=ref.ACTORS.index(who)
        q=truth[z]['state'] if lane else 0
        target=1<<q
        r=rec['rows'][checked]
        checked+=1
        require([e['target'],e['method'],e['path'],e['status'],who,q,t]==r[:2]+r[3:])
        if i in worn:
            require(worn[i][0]==who and worn[i][1]>=when)
        else:
            counts['new_unbound']+=1
        if lane and z not in calls:
            ret=returns[1][bisect_right(returns[1],t)]
            calls[z]=(i,t,when,ret,z in lost)
        tags=['all','q'+str(q)]
        if not lane:
            tags.append('routine')
        elif q==0:
            tags.append('prep')
        if prior[lane] is not None and prior[lane]!=q:
            tags+=['transition','to_q'+str(q)]
        prior[lane]=q
        base=forecasts[2][lane]
        for name,x in zip(arms,forecasts,strict=True):
            ans=x[lane]
            require(ans)
            union=x[0]|x[1]
            correct=ans==target
            v=dict(n=1,correct=int(correct),excluded=int(not ans&target),width=ans.bit_count(),
                   gain=int(correct and base!=target),loss=int(not correct and base==target),
                   added=int(bool(base&target) and not ans&target),
                   removed=int(not base&target and bool(ans&target)),
                   anonymous=int(union==target),anonymous_ex=int(not union&target),
                   unique_lane=int(not x[1-lane]),both=int(not x[1-lane] and correct),
                   alternative_q1_ex=int(not ans&2) if q==0 and lane else 0)
            for tag in tags:
                groups[tag][name].update(v)
    require(checked==len(rec['rows']) and counts['unbound']==rec['miss'])
    counts.update(bound=checked)
    for j,start in enumerate(stamps):
        if not j or start>=horizon:
            continue
        q=truth[j]['state']
        edge=min(horizon,start+.25,stamps[j+1] if j+1<len(stamps) else horizon)
        for col,name in enumerate(arms):
            v=dict(n=1)
            if j in calls:
                i,t,when,ret,ambiguous=calls[j]
                if name=='loss':
                    when=worn.get(i,(None,float('inf')))[1]
                target=1<<q
                masks=out[i][col]
                ans=masks[1]
                ok=ans==target
                v.update(observed=1,window=int(t<edge),correct=int(ok),
                         excluded=int(not ans&target),conditional=int(ok and t<edge),
                         known=int(when<edge),linked=int(ok and when<edge),
                         before=int(ok and when<min(edge,ret)),
                         clean=int(ok and not ambiguous and when<min(edge,ret)),
                         anonymous=int((masks[0]|masks[1])==target and t<edge),
                         unique=int(ok and not masks[0] and t<edge))
            groups['actual'][name].update(v)
            groups['actual_q'+str(q)][name].update(v)
    return groups,counts


def score(rows,seal,arms):
    groups=defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    counts=defaultdict(Counter)
    paired=defaultdict(Counter)
    for name,sub,raw,rec,out in rows:
        agg,c=block(raw,rec,out,arms)
        for part in [name]+(['r06_24'] if sub else []):
            counts[part].update(c)
            for key,summary in agg.items():
                for arm,v in summary.items():
                    groups[part][key][arm].update(v)
            tags=[v for k,v in agg.items() if k.startswith('to_q')]
            if tags:
                for arm in arms:
                    ok=all(5*u[arm]['correct']>=4*u[arm]['n'] and
                           20*u[arm]['excluded']<=u[arm]['n'] for u in tags)
                    paired[part+'/'+arm].update(n=1,passed=int(ok))
    require(sum(counts[n]['records'] for n in ('r04','r05','r06'))==276)
    for k,target in [('plain',400),('repeat',440),('prev',457)]:
        require(sum(groups[n]['transition'][k]['correct'] for n in ('r04','r05'))==target)
    require(groups['r06_24']['transition']['prev']['correct']==268)
    require(groups['r06_24']['actual']['prev']['conditional']==200)
    return dict(seal=seal,archives=groups,counts=counts,transition_records=paired)
