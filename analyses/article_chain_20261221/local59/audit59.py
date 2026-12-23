"""Audit without using plans or predictions as ground truth. Compare by task."""
from collections import Counter
import gzip
import json
from pathlib import Path
from statistics import median
import sys
import run59 as trial
from run59 import (HERE, ROLES, DELAYS, FAULTS, ARMS, ALL, check, grid, digest,
                   wire, manifest, estimate_local, intent, issue, observed, amend)
from audit58 import role, assess, in_time, correct, LIMIT
from archive56 import as_recorded

HASHES = {
    'smoke': ('26c73d4d7d53bce6bd70b68f71e39a3135facb2996b37ebd8fa46c69941d1bb9',
              '2e890dd7973e79ac7574cfa241bd1ae3f47dd65b75a03b2c3f9cbe456c991f49'),
    'full': ('5ed4a823594eb652342d7f694ded32ae91a1f4eaa1f673f3addf15d41931e282',
             '49773ba76b2ee51b86d449413910c33f76f03ae7052fdbe139a4178b084187a6')
}


def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    check((digest(raw['plan.json']),digest(raw['observed.jsonl']))==HASHES[mode])
    check(end['observed']==HASHES[mode][1] and head['code']==as_recorded(manifest(), 59))
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    bills,orders,records,issued=map(lines,('budget','order','receiver','observed'))
    plan=head['plan']
    check(len(issued)==len(plan)==len(head['sequence'])==(8 if mode=='smoke' else 720))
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
        t,outputs=event['times'],event['outputs']
        check(event['index']==n and len(event['input'])==2)
        for k,r in zip(('budget','order','pair'),('budget','order','receiver')):
            timing(r,t[k])
        seq=head['sequence'][n]
        check(sorted(seq)==sorted(outputs)==sorted(ARMS))
        opened=event['opened']
        prev=event['sampled']
        check(t['pair'][2]<=opened<=prev)
        for arm in seq:
            a=outputs[arm]
            check(prev<=a['received']<=t['pair'][3] and len(a['answers'])==2)
            check(a['ack']==digest(wire(a['answers'])))
            prev=a['received']
        docs,publications,jobs,scopes=[],[],[],[]
        for lane,(j,enough,use,delay,fault) in enumerate(pair):
            idx=2*n+lane
            b,d,r=bills[idx],orders[idx],records[idx]
            s=r['scope']
            check(t['budget'][2]<=b['read_ns']<=b['booked_ns']<=t['budget'][3])
            check(t['order'][2]<=d['issued']<=t['order'][3])
            due=opened+delay*1_000_000
            check(due<=r['start']<=r['finish']<=t['pair'][3])
            first=records[2*n]
            check(first['scope']['key'][:2]==s['key'][:2] and first['scope']['resource']==s['resource']
                  and opened==r['opened'])
            ids=[s['nonce'],*s['accounts'],*s['key'][2:4],s['key'][5]]
            if lane==0:
                ids.extend([s['resource'],*s['key'][:2]])
            check(len(set(ids))==len(ids) and not seen.intersection(ids))
            seen.update(ids)
            q,mechanism=role(b,d,r)
            check((q is None)==(fault in ('cancel','late_cancel')))
            if q is not None:
                check(mechanism=='q'+str(j))
                check(r['after'][use]-r['before'][use]==int(fault not in ('switch','late_switch')))
            check(r['revision']==1+int(fault in ('switch','cancel','late_switch','late_cancel')))
            check((b['initial']+b['price']<=b['cap'])==bool(enough))
            check(b['prior']-b['initial']==((1 if enough else -1)*b['price']
                  if fault=='concurrent' else 0))
            docs.append(dict(view=dict(scope=s,account=s['accounts'][1],limit=b['cap'],
                                       spent=b['initial'],price=b['price']),
                             debit=dict(scope=s,account=s['accounts'][1],before=b['prior'],
                                        after=b['final'],cost=b['price'])))
            publications.append(dict(scope=s,owner=d['final']))
            scopes.append(s)
            job=dict(scope=s,request=intent(s,j,use),revision=1)
            if fault in ('switch','cancel'):
                job=amend(job,fault)
            elif fault in ('late_switch','late_cancel'):
                # If SQL pickup beat the snapshot there are two admissible
                # orders. Never assume a new version was already available.
                live=event['input'][lane]['live']
                if live['revision']==2:
                    check(r['start']<=event['sampled'])
                    job=amend(job,fault[5:])
            jobs.append(job)
            data=event['input'][lane]
            methods={}
            for arm in ARMS:
                a=outputs[arm]
                answer=a['answers'][lane]
                lab=estimate_local(data,arm,exercise=True)
                public=estimate_local(data,arm)
                check(wire(answer)==wire(dict(scope=s,lab=lab,public=public)))
                check(not lab['automatic_defender_action_authorized']
                      and not public['automatic_defender_action_authorized']
                      and public['phases']==list(ALL))
                stamp=a['received']
                methods[arm]=dict(truth=q,age=stamp-opened,lead=r['start']-stamp,
                                  margin=due-stamp,arms={arm:lab['phases']},reason=lab['reason'])
            result.append(dict(truth=q,mechanism=mechanism,fault=fault,delay=delay,
                               drift=r['start']-due,setup=t['pair'][0]-t['budget'][0],
                               methods=methods,position=seq.index('ledger'),sampled=event['sampled']-opened))
        _,_,base,conditions=issue(None,pair,scopes,docs,publications)
        check(wire(observed(base,jobs,conditions))==wire(event['input']))
    for k in ROLES:
        timing(k,end['reads'][k])
    return result,{k:digest(v) for k,v in raw.items()}


def times(values):
    return [min(values),median(values),max(values)]


def score(rows,arm):
    items=[r['methods'][arm] for r in rows]
    return dict(**assess(items,arm), before=sum(map(in_time,items)),
                planned=sum(x['margin']>0 and x['age']<LIMIT for x in items),
                age_ns=times([x['age'] for x in items]),lead_ns=times([x['lead'] for x in items]))


def good(row,m):
    x=row['methods'][m]
    return in_time(x) and correct(x,m)


def compare(rows):
    if not rows:
        return None
    data={m:score(rows,m) for m in ARMS}
    for arm in ('queued','dispatch'):
        data[arm]['vs_ledger']=dict(both=sum(good(r,arm) and good(r,'ledger') for r in rows),
                                   ledger_only=sum(good(r,'ledger') and not good(r,arm) for r in rows),
                                   other_only=sum(good(r,arm) and not good(r,'ledger') for r in rows),
                                   neither=sum(not good(r,arm) and not good(r,'ledger') for r in rows))
    return data


def summary(mode):
    rows,sha=replay(mode)
    live=[r for r in rows if r['truth']]
    cancelled=[r for r in rows if not r['truth']]
    pairs=list(zip(rows[::2],rows[1::2]))
    matched=[p for p in pairs if all(r['truth'] for r in p) and p[0]['mechanism']==p[1]['mechanism']]
    opposite=[p for p in matched if p[0]['truth']!=p[1]['truth']]
    full=dict(sha=sha,completed=compare(live),initial=compare([r for r in live if r['fault'] in FAULTS[:16]]),
              setup_ns=times([r['setup'] for r in rows]), drift_ns=times([r['drift'] for r in live]),
              snapshot_ns=times([r['sampled'] for r in rows]),
              pairs=dict(n=len(pairs),matched=len(matched),opposite=len(opposite),
                         both_current={m:sum(all(good(r,m) for r in p) for p in opposite) for m in ARMS}),
              cancelled={})
    for k in ('cancel','late_cancel'):
        c=[r for r in cancelled if r['fault']==k]
        group=dict(n=len(c))
        for m in ARMS:
            items=[r['methods'][m] for r in c]
            singletons=[x for x in items if len(x['arms'][m])==1]
            group[m]=dict(singletons=len(singletons),early_singletons=sum(map(in_time,singletons)),
                          withdrawn=sum(x['reason']=='withdrawn' for x in items))
        full['cancelled'][k]=group
    if mode=='full':
        check(len(live)==1320 and len(cancelled)==120)
        for col,group in (('truth',ALL),('fault',FAULTS),('delay',DELAYS),('position',range(3))):
            full[col]={str(k):compare([r for r in live if r[col]==k]) for k in group}
        full['passes']={m:all(full['truth'][q][m]['thresholds'] for q in ALL) for m in ARMS}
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
