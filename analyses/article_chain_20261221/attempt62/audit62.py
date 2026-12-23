"""Reproduce the observed prefix and compare it with independent private SQL journals."""
from collections import Counter
import gzip
from itertools import combinations
import json
from statistics import median
import sys
from run62 import (HERE, ROLES, DELAYS, FAULTS, ARMS, ALL, check, grid, digest,
                   wire, manifest, intent, envelope, tags, instructions, messages)
from reference56 import _effect
from archive56 import as_recorded

LIMIT=250_000_000


def truth(o,r):
    """No client request, publication, scenario code, or prediction used here."""
    s=o['scope']
    check(wire(s)==wire(r['scope']) and type(o['final']) is int and o['final'] in (0,1))
    for k in ('before','after'):
        check(len(r[k])==2 and all(type(x) is int and x>=0 for x in r[k]))
    delta=[a-b for b,a in zip(r['before'],r['after'])]
    check(delta in ([0,1],[1,0]))
    kind=_effect(s,r['effect'])
    return ('q0' if delta[o['final']] else kind),kind,delta.index(1)


def compare(expected,received):
    check(set(expected)==set(received))
    for field in expected:
        check(Counter(map(wire,expected[field]))==Counter(map(wire,received[field])))


def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    check({k:digest(v) for k,v in raw.items()}==pins)
    check(end['observed']==pins['observed.jsonl'] and head['code']==as_recorded(manifest(), 62))
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    owners,bills,orders,records,issued=map(lines,('owner','budget','order','receiver','observed'))
    plan=head['plan']
    check(len(issued)==len(plan)==len(head['sequence'])==len(head['lanes'])==(8 if mode=='smoke' else 1920))
    check(len(owners)==len(bills)==len(orders)==len(records)==2*len(issued))
    check(Counter(map(tuple,plan))<=Counter(map(tuple,grid())))
    last=Counter()
    def timing(stage,clocks):
        a,b,c,d=clocks
        check(all(type(t) is int for t in clocks))
        check(last['local']<=a<=b and last[stage]<=c<=d)
        last['local'],last[stage]=b,d
    result=[]
    seen=set()
    for n,((j,a,b,x,y,delay,fault),event) in enumerate(zip(plan,issued)):
        t,outputs=event['times'],event['outputs']
        check(event['index']==n and len(event['input'])==2)
        for k,r in zip(('commission','budget','change','order','pair'),('owner','budget','owner','order','receiver')):
            timing(r,t[k])
        seq=head['sequence'][n]
        lane=head['lanes'][n]
        check(lane in (0,1) and sorted(seq)==sorted(outputs)==sorted(ARMS))
        opened=event['opened']
        prev=event['sampled']
        check(t['pair'][2]<=opened<=prev)
        for arm in seq:
            out=outputs[arm]
            check(prev<=out['received']<=t['pair'][3] and len(out['answers'])==2)
            check(out['ack']==digest(wire(out['answers'])))
            prev=out['received']
        scopes=[r['scope'] for r in records[2*n:2*n+2]]
        check(sorted(s['key'][6] for s in scopes)==[1,2])
        check(tags(scopes[0])['group']==tags(scopes[1])['group'])
        check(scopes[0]['accounts']==scopes[1]['accounts'])
        pay,approve,changes=instructions(scopes,[a,b],fault,lane)
        docs,posts=[],[]
        for i,s in enumerate(scopes):
            idx=2*n+i
            r,o,p,d=records[idx],owners[idx],bills[idx],orders[idx]
            check(wire(s)==wire(o['scope'])==wire(p['scope'])==wire(d['scope']))
            check(t['commission'][2]<=o['issued']<=t['commission'][3])
            check(t['order'][2]<=d['committed']<=t['order'][3])
            check(t['budget'][2]<=p['committed']<=t['budget'][3])
            check(o['initial']==[a,b][i] and o['final']==o['initial']^int(s['key'][3] in changes))
            ids=[s['nonce'],s['key'][3],s['key'][5]]
            if i==0:
                ids.extend([*s['accounts'],*s['key'][:3],s['resource']])
            post=p['value']
            start=post['before']
            balances=list(start)
            balances[pay[i][1]]+=1
            check(wire(post)==wire(dict(**tags(s),before=start,after=balances)))
            posts.append(post)
            doc=d['value']
            check(len(doc['orders'])==len(approve[i][1]))
            routes=[]
            for row,(v,dst) in zip(doc['orders'],approve[i][1]):
                ticket=row['ticket']
                check(wire(row)==wire(dict(**tags(s),version=v,ticket=ticket)))
                if dst is None:
                    check(ticket is None)
                else:
                    check(type(ticket) is str and len(ticket)==32)
                    ids.append(ticket)
                    routes.append(dict(ticket=ticket,destination=s['accounts'][dst]))
            check(wire(routes)==wire(doc['routes']))
            check(len(set(ids))==len(ids) and not seen.intersection(ids))
            seen.update(ids)
            docs.append(doc)
        expected=messages(docs,posts,fault,lane)
        for i,s in enumerate(scopes):
            idx=2*n+i
            r,o=records[idx],owners[idx]
            actual,kind,used=truth(o,r)
            check(kind=='q'+str(j) and used==[x,y][i])
            check(r['effect']['page']==records[2*n]['effect']['page'])
            live=dict(scope=s,revision=1,request=intent(s,j,used))
            q=event['input'][i]
            check(wire(q['live'])==wire(live) and wire(s)==wire(q['scope']) and r['revision']==1)
            compare(expected,{k:v for k,v in q.items() if k not in ('scope','live')})
            due=opened+delay*1_000_000
            check(r['opened']==opened and due<=r['start']<=r['finish']<=t['pair'][3])
            judged={}
            for arm in ARMS:
                out=outputs[arm]
                ans=out['answers'][i]
                check(wire(ans)==wire(envelope(q,arm)))
                check(not ans['public']['automatic_defender_action_authorized']
                      and not ans['lab']['automatic_defender_action_authorized']
                      and ans['public']['phases']==list(ALL))
                pred=ans['lab']['phases']
                check(len(pred)>0 and set(pred)<=set(ALL))
                when=out['received']
                lag=when-opened
                right=pred==[actual]
                judged[arm]=dict(answer=pred,right=right,excluded=actual not in pred,
                                 timely=right and lag<LIMIT and when<r['start'],
                                 planned=right and lag<LIMIT and when<due,lag=lag,slot=seq.index(arm))
            result.append(dict(truth=actual,kind=kind,chosen=i==lane,used=used,delay=delay,
                               matched=a==b,fault=fault,judged=judged,
                               preparation=t['pair'][0]-t['commission'][0]))
    for k in ('owner','budget','order','receiver'):
        timing(k,end['reads'][k])
    return result


def compare_arms(rows):
    by_arm={}
    for arm in ARMS:
        a=[r['judged'][arm] for r in rows]
        ok=sum(x['timely'] for x in a)
        late=sum(x['right'] for x in a)-ok
        bad=sum(x['excluded'] for x in a)
        unsure=sum(len(x['answer'])>1 and not x['excluded'] for x in a)
        check(ok+bad+late+unsure==len(a))
        times=sorted(x['lag'] for x in a)
        by_arm[arm]=dict(n=len(a),timely=ok,late=late,excluded=bad,uncertain=unsure,
                         planned=sum(x['planned'] for x in a),
                         delivered_in_250=sum(x<LIMIT for x in times),
                         median_ns=median(times) if times else None,
                         p95_ns=times[(95*len(times)+99)//100-1] if times else None,
                         thresholds=bool(a) and ok*5>=4*len(a) and bad*20<=len(a))
    return by_arm


def paired(rows):
    out={}
    for left,right in combinations(ARMS,2):
        pairs=[(r['judged'][left],r['judged'][right]) for r in rows]
        out[left+'_'+right]=dict(left_only=sum(a['timely'] and not b['timely'] for a,b in pairs),
                    right_only=sum(b['timely'] and not a['timely'] for a,b in pairs),
                    same=sum(a['answer']==b['answer'] for a,b in pairs),
                    both_wrong=sum(a['excluded'] and b['excluded'] for a,b in pairs))
    return out


def summary(mode):
    rows=replay(mode)
    first,second=rows[::2],rows[1::2]
    mixed=[(a,b) for a,b in zip(first,second) if a['truth']!=b['truth']]
    def both(items):
        return dict(n=len(items),**{m:sum(a['judged'][m]['timely'] and b['judged'][m]['timely']
                                          for a,b in items) for m in ARMS})
    table=dict(total=compare_arms(rows),paired=paired(rows),mixed=both(mixed),
               mixed_same_user=both([(a,b) for a,b in mixed if a['used']==b['used']]),
               preparation_median_ns=median(r['preparation'] for r in first))
    if mode=='full':
        for name,levels in (('truth',ALL),('fault',FAULTS),('delay',DELAYS)):
            table[name]={str(k):compare_arms([r for r in rows if r[name]==k]) for k in levels}
        table['chosen']={k:compare_arms([r for r in rows if r['chosen'] and r['fault']==k]) for k in FAULTS}
        table['clean']={str(b):compare_arms([r for r in rows if r['fault']=='clean' and r['matched']==b])
                        for b in (True,False)}
        table['passes']={m:all(table['truth'][q][m]['thresholds'] for q in ALL) for m in ARMS}
        table['position']={str(i):{m:compare_arms([r for r in rows if r['judged'][m]['slot']==i])[m]
                                   for m in ARMS} for i in range(len(ARMS))}
    return table


if __name__=='__main__':
    data={name:summary(name) for name in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures, all four arms, task receipts, private outcomes and clock order.')
    print(data['full']['passes'])
