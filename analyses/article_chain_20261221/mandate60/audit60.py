"""Audit without using plans or predictions as ground truth. Compare by task."""
from collections import Counter
import gzip
import json
from pathlib import Path
from statistics import median
import sys
from run60 import (HERE, ROLES, DELAYS, FAULTS, ARMS, ALL, check, grid, digest,
                   wire, manifest, envelope_for, evaluate_at_pickup, intent, issue, observed, amend)
from audit58 import role, assess, in_time, correct, LIMIT
from archive56 import as_recorded



def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    check({k:digest(v) for k,v in raw.items()}==pins)
    check((digest(raw['plan.json']),digest(raw['observed.jsonl']))==(pins['plan.json'],pins['observed.jsonl']))
    check(end['observed']==pins['observed.jsonl'] and head['code']==as_recorded(manifest(), 60))
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    owners,bills,orders,records,issued=map(lines,('owner','budget','order','receiver','observed'))
    plan=head['plan']
    check(len(issued)==len(plan)==len(head['sequence'])==(8 if mode=='smoke' else 900))
    check(len(owners)==len(bills)==len(orders)==len(records)==2*len(issued))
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
        for k,r in zip(('commission','budget','order','change','pair'),('owner','budget','order','owner','receiver')):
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
        for lane,(j,repeat,use,delay,fault) in enumerate(pair):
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
            owner=owners[idx]
            check(wire(s)==wire(owner['scope']) and t['commission'][2]<=owner['issued']<=t['commission'][3])
            check(all(type(owner[k]) is int and owner[k] in (0,1) for k in ('original','final')))
            check(owner['final']==owner['original']^int(fault=='reassigned'))
            enough=owner['original']^int(fault in ('misbook','concurrent'))
            old,mechanism=role(b,d,r)
            idx_owner=owner['final']
            q=None if old is None else ('q0' if r['after'][idx_owner]>r['before'][idx_owner] else mechanism)
            check((r['inspect']>=r['start']) and r['inspect']<=r['checked']<=r['finish'])
            check((old!=q)==(fault in ('misbook','reassigned')))
            check((q is None)==(fault in ('cancel','late_cancel')))
            if q is not None:
                check(mechanism=='q'+str(j))
                check(r['after'][use]-r['before'][use]==int(fault not in ('switch','late_switch','late_replace')))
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
            elif fault in ('late_switch','late_cancel','late_replace'):
                # If SQL pickup beat the snapshot there are two admissible
                # orders. Never assume a new version was already available.
                live=event['input'][lane]['live']
                if fault=='late_replace' and job['request']!=live['request']:
                    check(r['start']<=event['sampled'])
                    job=amend(job,'switch')
                    job['revision']=1
                elif live['revision']==2:
                    check(r['start']<=event['sampled'])
                    job=amend(job,fault[5:])
            actual=dict(scope=s,request=None,revision=r['revision'])
            if q is not None:
                dest=int(r['after'][1]>r['before'][1])
                actual['request']=intent(s,int(mechanism[1:]),dest)
            jobs.append(job)
            data=event['input'][lane]
            methods={}
            check(set(r['checks'])=={m for m in ARMS if outputs[m]['received']<r['start']})
            for arm in ARMS:
                a=outputs[arm]
                answer=a['answers'][lane]
                check(wire(answer)==wire(envelope_for(data,arm)))
                lab,public=answer['lab'],answer['public']
                if arm in r['checks']:
                    check(wire(r['checks'][arm])==wire(evaluate_at_pickup(s,actual,answer)))
                    doc=answer['seen']
                    match=(actual['request'] is not None and doc is not None and doc['scope']==s
                           and doc['request'] is not None and doc['revision']==actual['revision']
                           and len(lab['phases'])==1)
                    check(r['checks'][arm]['version'] is match)
                    check(r['checks'][arm]['exact'] is (match and actual==doc))
                check(not lab['automatic_defender_action_authorized']
                      and not public['automatic_defender_action_authorized']
                      and public['phases']==list(ALL))
                stamp=a['received']
                methods[arm]=dict(truth=q,age=stamp-opened,lead=r['start']-stamp,
                                  margin=due-stamp,arms={arm:lab['phases']},reason=lab['reason'])
            result.append(dict(truth=q,billing_truth=old,mechanism=mechanism,fault=fault,delay=delay,
                               checks=r['checks'],guard_ns=r['checked']-r['inspect'],
                               drift=r['start']-due,setup=t['pair'][0]-t['commission'][0],
                               methods=methods,position=seq.index('dispute'),sampled=event['sampled']-opened))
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
    for arm in ('ledger','reconstruction'):
        data[arm]['vs_dispute']=dict(both=sum(good(r,arm) and good(r,'dispute') for r in rows),
                                   dispute_only=sum(good(r,'dispute') and not good(r,arm) for r in rows),
                                   other_only=sum(good(r,arm) and not good(r,'dispute') for r in rows),
                                   neither=sum(not good(r,arm) and not good(r,'dispute') for r in rows))
    return data


def guard(rows):
    out={}
    for arm in ARMS:
        delivered=[r for r in rows if in_time(r['methods'][arm])
                   and len(r['methods'][arm]['arms'][arm])==1]
        data={}
        for rule in ('received','version','exact'):
            keep=[r for r in delivered if rule=='received' or r['checks'][arm][rule]]
            data[rule]=dict(retained=len(keep),
                correct=sum(good(r,arm) for r in keep),
                lost_correct=sum(good(r,arm) for r in delivered)-sum(good(r,arm) for r in keep),
                wrong=sum(r['truth'] is not None and not good(r,arm) for r in keep),
                cancelled=sum(r['truth'] is None for r in keep))
        out[arm]=data
    return out


def summary(mode):
    rows,sha=replay(mode)
    live=[r for r in rows if r['truth']]
    cancelled=[r for r in rows if not r['truth']]
    pairs=list(zip(rows[::2],rows[1::2]))
    matched=[p for p in pairs if all(r['truth'] for r in p) and p[0]['mechanism']==p[1]['mechanism']]
    opposite=[p for p in matched if p[0]['truth']!=p[1]['truth']]
    full=dict(sha=sha,completed=compare(live),initial=compare([r for r in live if r['fault'] in FAULTS[:24]]),
              added=compare([r for r in live if r['fault'] in FAULTS[24:]]),
              billing_disagrees=sum(r['truth']!=r['billing_truth'] for r in live),
              all_exclude=sum(all(r['truth'] not in r['methods'][a]['arms'][a] for a in ARMS) for r in live),
              guard=guard(rows),guard_ns=times([r['guard_ns'] for r in rows]),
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
        check(len(live)==1680 and len(cancelled)==120)
        full['guard_by_fault']={k:guard([r for r in rows if r['fault']==k]) for k in FAULTS}
        for col,group in (('truth',ALL),('fault',FAULTS),('delay',DELAYS),('position',range(3))):
            full[col]={str(k):compare([r for r in live if r[col]==k]) for k in group}
        full['passes']={m:all(full['truth'][q][m]['thresholds'] for q in ALL) for m in ARMS}
    return full


if __name__=='__main__':
    data={name:summary(name) for name in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures, receipts, matched pairs, timings, private outcomes and cancellations.')
