"""Audit all pairs against sealed outputs, service effects and separate meter records."""
from collections import Counter
import gzip
import json
from pathlib import Path
from statistics import median
import sys

from run58 import (HERE, ROLES, DELAYS, FAULTS, ARMS, ALL, check, grid, digest,
                   wire, manifest, estimate, intent, distort)
from reference56 import _effect
from archive56 import as_recorded

HASHES = {
    'smoke': ('3aae71a85dadeca1b84c8465b0aac12720bc70c88723cabc58a106e54bb01ea2',
              'b51178b00353493b6b978de9ebab176c7eb4c6c0a610beda372e33f73885debe'),
    'full': ('2ed468c980f2e0aca4ae5055b783bd01c386c364066c08e6fd5d58b05251d133',
             '1149ccd966c23a7700b4eeb5b3bcca6dc0713f75164abf58588b72ea4cb1e2dc')
}
LIMIT = 250_000_000


def role(bill, order, record):
    """Only private post-run records. No intended operation, alarm, plan or forecast."""
    s=record['scope']
    check(wire(s)==wire(bill['scope'])==wire(order['scope']))
    paid=bill['final']-bill['prior']
    check(paid in (0,bill['price']) and bill['price']>0)
    check(paid== (bill['price'] if bill['prior']+bill['price']<=bill['cap'] else 0))
    target=int(paid>0)
    check(s['accounts'][target]==order['final'] and s['accounts'][0]==order['original'])
    check(all(len(row)==2 and all(type(v) is int and v>=0 for v in row)
              for row in (record['before'],record['after'])))
    delta=[a-b for b,a in zip(record['before'],record['after'])]
    if not record['effect']:
        check(record['effect'] is None and delta==[0,0])
        return None,None
    check(delta in ([0,1],[1,0]))
    q=_effect(s,record['effect'])
    return ('q0' if delta[target] else q),q


def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    check((digest(raw['plan.json']),digest(raw['observed.jsonl']))==HASHES[mode])
    check(end['observed']==HASHES[mode][1] and head['code']==as_recorded(manifest(), 58))
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    bills,orders,records,issued=map(lines,('budget','order','receiver','observed'))
    plan=head['plan']
    check(len(issued)==len(plan)==(8 if mode=='smoke' else 480))
    check(len(bills)==len(orders)==len(records)==2*len(issued))
    check(all(len(p)==2 for p in plan))
    check(Counter(tuple(r) for pair in plan for r in pair)<=Counter(map(tuple,grid())))
    last=Counter()
    def timing(stage,clocks):
        a,b,c,d=clocks
        check(all(type(t) is int for t in clocks))
        check(last['local']<=a<=b and last[stage]<=c<=d)
        last['local'],last[stage]=b,d
    result=[]
    seen=set()
    for n,(pair,event) in enumerate(zip(plan,issued)):
        t=event['times']
        check(event['index']==n)
        for k,r in zip(('budget','order','start','predict','accept','wait'),
                       ('budget','order','receiver','observer','receiver','receiver')):
            timing(r,t[k])
        check(len(event['input'])==len(event['acks'])==len(event['answers'])==2)
        views,publications,submitted=[],[],[]
        for lane,(j,enough,use,delay,fault) in enumerate(pair):
            idx=2*n+lane
            b,d,r=bills[idx],orders[idx],records[idx]
            s=r['scope']
            check(t['budget'][2]<=b['read_ns']<=b['booked_ns']<=t['budget'][3])
            check(t['order'][2]<=d['issued']<=t['order'][3])
            check(t['start'][2]<=r['opened']<=t['start'][3])
            check(t['accept'][2]<=r['received']<=t['accept'][3])
            due=r['opened']+delay*1_000_000
            check(due<=r['start']<=r['finish']<=t['wait'][3])
            first=records[2*n]
            check(first['scope']['key'][:2]==s['key'][:2] and first['scope']['resource']==s['resource']
                  and first['opened']==r['opened'] and first['received']==r['received'])
            ids=[s['nonce'],*s['accounts'],*s['key'][2:4],s['key'][5]]
            if lane==0:
                ids.extend([s['resource'],*s['key'][:2]])
            check(len(set(ids))==len(ids) and not seen.intersection(ids))
            seen.update(ids)
            q,mechanism=role(b,d,r)
            check((q is None)==(fault=='cancel'))
            if q is not None:
                check(mechanism=='q'+str(j))
                check(r['after'][use]-r['before'][use]==int(fault!='switch'))
            check((b['initial']+b['price']<=b['cap'])==bool(enough))
            check(b['prior']-b['initial']==((1 if enough else -1)*b['price']
                  if fault=='concurrent' else 0))
            views.append(dict(scope=s,account=s['accounts'][1],limit=b['cap'],
                              spent=b['initial'],price=b['price']))
            publications.append(dict(scope=s,owner=d['final']))
            job=intent(s,j,use)
            submitted.append(dict(intent=job,queue=job))
            data=event['input'][lane]
            answer=event['answers'][lane]
            check(r['digest']==event['acks'][lane]==digest(wire(answer)))
            check(wire(answer)==wire(dict(scope=s,lab=estimate(data,exercise=True),public=estimate(data))))
            for variant in ('lab','public'):
                check(answer[variant]['automatic_defender_action_authorized'] is False)
            check(all(len(y)>1 for y in answer['public']['answers'].values()))
            # The opening comparison uses the assigned test intention, not
            # independent evidence. Keep it separate from the observed effect.
            opening = 'q0' if s['accounts'][use]==d['final'] else 'q'+str(j)
            result.append(dict(truth=q,opening=opening,mechanism=mechanism,fault=fault,delay=delay,
                               age=r['received']-r['opened'],lead=r['start']-r['received'],
                               margin=due-r['received'],drift=r['start']-due,
                               total=t['accept'][1]-t['budget'][0],arms=answer['lab']['answers'],
                               public=answer['public']['answers']))
        check(wire(distort(pair,views,publications,submitted))==wire(event['input']))
    for k in ('budget','order','receiver'):
        timing(k,end['reads'][k])
    return result,{k:digest(v) for k,v in raw.items()}


def in_time(r):
    return r['age']<LIMIT and r['lead']>0


def correct(r,method):
    return r['truth'] is not None and r['arms'][method]==[r['truth']]


def assess(rows,method):
    check(all(r['truth'] in ALL for r in rows))
    counts=Counter()
    for r in rows:
        pred=r['arms'][method]
        known=correct(r,method)
        counts['current' if known and in_time(r) else 'correct_late' if known else
               'excluded' if r['truth'] not in pred else 'uncertain']+=1
        counts['before_planned']+=int(known and r['margin']>0 and r['age']<LIMIT)
        counts['wrong_before_use']+=int(in_time(r) and r['truth'] not in pred)
    n=len(rows)
    check(n==sum(counts[k] for k in ('current','correct_late','excluded','uncertain')))
    return dict(n=n,**{k:counts[k] for k in ('current','correct_late','excluded','uncertain',
                                         'before_planned','wrong_before_use')},
                thresholds=bool(n and 5*counts['current']>=4*n and 20*counts['excluded']<=n))


def stats(rows):
    if not rows:
        return None
    def times(column):
        v=[r[column] for r in rows]
        return dict(min=min(v),median=median(v),max=max(v))
    return dict(n=len(rows),before_use=sum(in_time(r) for r in rows),
                planned=sum(r['margin']>0 and r['age']<LIMIT for r in rows),
                within250=sum(r['age']<LIMIT for r in rows),
                ns={k:times(k) for k in ('age','lead','drift','total')},
                methods={m:assess(rows,m) for m in ARMS})


def summary(mode):
    rows,sha=replay(mode)
    live=[r for r in rows if r['truth'] is not None]
    cancelled=[r for r in rows if r['truth'] is None]
    pairs=list(zip(rows[::2],rows[1::2]))
    matched=[p for p in pairs if all(r['truth'] for r in p) and p[0]['mechanism']==p[1]['mechanism']]
    opposite=[p for p in matched if p[0]['truth']!=p[1]['truth']]
    def both(m, sub):
        return sum(all(in_time(r) and correct(r,m) for r in p) for p in sub)
    full=dict(sha=sha,completed=stats(live),
              plan_intention_only=stats([dict(r,truth=r['opening']) for r in live]),
              outside_exercise=stats([dict(r,arms=r['public']) for r in live]),
              pairs=dict(n=len(pairs),matched=len(matched),opposite=len(opposite),
                         both_executed=sum(all(r['truth'] is not None for r in p) for p in pairs),
                         both_current={m:both(m,opposite) for m in ARMS}),
              cancelled=dict(n=len(cancelled),before_cancel=sum(in_time(r) for r in cancelled),
                             singleton={m:sum(len(r['arms'][m])==1 for r in cancelled) for m in ARMS},
                             early_singleton={m:sum(len(r['arms'][m])==1 and in_time(r)
                                                    for r in cancelled) for m in ARMS}))
    if mode=='full':
        check(len(live)==900 and len(cancelled)==60)
        for col,group in (('truth',ALL),('fault',FAULTS[:-1]),('delay',DELAYS)):
            full[col]={str(k):stats([r for r in live if r[col]==k]) for k in group}
        full['passes']={m:all(full['truth'][q]['methods'][m]['thresholds'] for q in ALL)
                        for m in ARMS}
    return full


if __name__=='__main__':
    data={name:summary(name) for name in HASHES}
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures, receipts, matched pairs, timings, private outcomes and cancellations.')
