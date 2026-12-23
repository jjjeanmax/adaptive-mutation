"""Reproduce the two measurement cuts. No prediction is backdated."""
from collections import Counter
import gzip
import json
from statistics import median
import sys
from run64 import HERE,FAULTS,ROLES,ARMS,METHODS,check,digest,wire,grid,inputs,manifest,predict,update
from audit63 import ALL,LIMIT,growth,evidence


def observed_truth(rec,owner,accounts,length):
    check(owner['attempt']==rec['attempt'] and len(rec['rows'])==5)
    check(rec['prior']['before']==[0]*5 and rec['prior']['after']==rec['effect']['before'])
    previous=growth(rec['prior'])
    counts=[len(t) for t in rec['rows']]
    check(counts==rec['effect']['after'])
    change=[n-p for n,p in zip(counts,rec['prior']['after'])]
    check(sorted(change)==[0,0,0,0,length])
    current=change.index(length)+1
    k,body=rec['page']
    check(k==rec['attempt'][4] and k!=body)
    expected=[[k,len(k)],[k,1],[k,1],[k,'from_a_to_b'],[k,body]]
    for i,table in enumerate(rec['rows']):
        check(wire(table)==wire([expected[i]]*counts[i]))
    u=rec['units']
    check(sorted(u)==[0,0,1] and all(type(x) is int for x in u))
    intended=accounts.index(owner['chain'][-1])
    recipient=u.index(1)
    return previous,current,recipient,('q0' if intended==recipient else ALL[current])


def verdict(truth,ans,t,r,mid,earlier):
    p=ans['phases']
    check(p and set(p)<=set(ALL) and not ans['automatic_defender_action_authorized'])
    ok=t-r['opened']<LIMIT and (r['start']<t<r['finish'] if mid else t<r['start'])
    narrowed=set(p)<set(earlier)
    return dict(correct=p==[truth],timely=p==[truth] and ok,excluded=truth not in p,
                delivered=ok,lag=t-r['opened'],width=len(p),reduced=narrowed and ok,
                supported_reduction=narrowed and ok and truth in p,
                focus=(set(p)&{'q3','q5'}=={truth} and ok),
                before_commit=ok and t<r['committing'],before_commit_hit=ok and t<r['committing'] and p==[truth],
                after_start=t-r['start'] if mid else None,mid=mid)


def replay(mode):
    base=HERE/mode
    raw={p.name[:-3]:gzip.decompress(p.read_bytes()) for p in base.glob('*.gz')}
    head,end=[json.loads(raw[k+'.json']) for k in ('plan','finish')]
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    check({k:digest(v) for k,v in raw.items()}==pins)
    check(end['observed']==pins['observed.jsonl'] and head['code']==manifest())
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(set(head['guests'])==set(ROLES) and all(v['role']==k and v['resolution']>0
                                                for k,v in head['guests'].items()))
    def lines(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    ledgers={k:lines(k) for k in ROLES}
    issued=lines('observed')
    plan=head['plan']
    check(len(issued)==len(plan)==len(head['sequence'])==len(head['lanes'])==len(head['peerspec'])
          ==(8 if mode=='smoke' else len(grid())))
    check(all(len(t)==2*len(issued) for t in ledgers.values()))
    check(Counter(map(tuple,plan))<=Counter(map(tuple,grid())))
    last=Counter()
    def timing(stage,clocks):
        a,b,c,d=clocks
        check(all(type(t) is int for t in clocks))
        check(last['local']<=a<=b and last[stage]<=c<=d)
        last['local'],last[stage]=b,d
    result=[]
    seen=set()
    for n,((old,new,initial,dest,fault,length),event) in enumerate(zip(plan,issued)):
        t,outputs=event['times'],event['outputs']
        check(event['index']==n and len(event['input'])==len(event['updates'])==2)
        for stage in ROLES:
            timing(stage,t[stage if stage!='receiver' else 'pair'])
        seq=head['sequence'][n]
        lane=head['lanes'][n]
        check(lane in (0,1) and sorted(seq)==sorted(outputs)==sorted(ARMS))
        opened,cut=event['opened'],event['cut']
        check(t['pair'][2]<=opened<=cut)
        prev=cut
        for arm in seq:
            out=outputs[arm]
            check(prev<=out['received']<=t['pair'][3] and len(out['answers'])==2)
            check(out['ack']==digest(wire(out['answers'])))
            prev=out['received']
        one,two=event['input']
        accounts=one['accounts']
        keys=[one['attempt'],two['attempt']]
        check(keys[0][:3]==keys[1][:3] and keys[0][4]==keys[1][4])
        check(one['request']==two['request']==dict(read='page',destination=accounts[dest]))
        check(accounts==two['accounts'] and len(set(accounts))==3)
        check(all(len(k)==7 and len(set(k+accounts))==10 for k in keys))
        check(not seen.intersection(x[3] for x in keys) and keys[0][3]!=keys[1][3])
        seen.update(x[3] for x in keys)
        args=[(old,new,initial,fault) if i==lane else (*head['peerspec'][n],'base')
              for i in range(2)]
        docs=[[],[]]
        for i,k in enumerate(keys):
            a,b,c,f=args[i]
            intended=inputs(accounts,k,c,f)
            for role in ROLES[:-1]:
                log=ledgers[role][2*n+i]
                check(log['attempt']==k and log['chain']==intended[role][1])
                check(t[role][2]<=log['registered']<=t[role][3])
                for v,item in enumerate(log['chain'],1):
                    docs[i].append(dict(attempt=k,source={'owner':'notice','order':'route',
                                       'budget':'budget'}[role],version=v,value=None if role=='owner' else item))
        for i,p in enumerate((one,two)):
            idx=2*n+i
            r=ledgers['receiver'][idx]
            o=ledgers['owner'][idx]
            a,b,c,f=args[i]
            prior,current,user,truth=observed_truth(r,o,accounts,length)
            check((prior,current,user)==(a,b,dest) and p['cut']==cut and p['attempt']==r['attempt'])
            check(r['page']==ledgers['receiver'][2*n]['page'])
            check(t['pair'][2]<=r['ready']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['finish']<=t['pair'][3])
            early=docs[i].copy()
            early.append(dict(attempt=keys[i],source='previous',version=1,
                              value=[int(k==prior) for k in range(1,6)]))
            check(evidence(p['events'])==Counter(map(wire,early)))
            check(set(p)=={'attempt','accounts','request','events','cut'})
            check(all(r['ready']<=e['received']<cut for e in p['events']))
            judged={}
            for arm in ARMS:
                out=outputs[arm]
                ans=out['answers'][i]
                check(ans['attempt']==keys[i] and set(ans)=={'attempt','lab','public'})
                for side in ('lab','public'):
                    check(wire(ans[side])==wire(predict(p,arm,exercise=side=='lab')))
                check(ans['public']['phases']==ALL and not ans['public']['automatic_defender_action_authorized'])
                check(ans['lab']['reason']!='invalid')
                judged[arm]=verdict(truth,ans['lab'],out['received'],r,False,ALL)
            first=r['first']
            check(first['attempt']==keys[i] and set(first)=={'attempt','at','columns'})
            check(r['start']<=first['at']<r['committing']<=r['finish'])
            check(first['columns'][:2]==['k','body'])
            upd=event['updates'][i]
            check(bool(upd)==(f!='missing'))
            before=outputs['strict']['answers'][i]['lab']['phases']
            for arm in METHODS:
                if not upd:
                    judged[arm]=dict(judged['strict'],reduced=False,supported_reduction=False)
                    continue
                check(upd['message']==first and upd['ack']==digest(wire(upd['answers'])))
                check(first['at']<=upd['receipt']<=upd['received']<=t['pair'][3])
                check(set(upd['answers'])==set(METHODS))
                answers=upd['answers'][arm]
                check(set(answers)=={'lab','public'} and answers['lab']['updated'])
                for side in ('lab','public'):
                    check(wire(answers[side])==wire(update(p,first,upd['receipt'],arm,exercise=side=='lab')))
                check(answers['public']['phases']==ALL and not answers['public']['automatic_defender_action_authorized'])
                judged[arm]=verdict(truth,answers['lab'],upd['received'],r,True,before)
            result.append(dict(truth=truth,prior=prior,current=current,chosen=i==lane,
                               fault=f,length=length,changed=prior!=current,judged=judged,
                               columns=','.join(first['columns']),duration=r['finish']-r['start'],
                               preliminary=first['at']-r['start'],delivered=bool(upd)))
    for role in ROLES:
        timing(role,end['reads'][role])
    return result


def table(rows):
    by_arm={}
    for arm in (*ARMS,*METHODS):
        a=[r['judged'][arm] for r in rows]
        ok=sum(x['timely'] for x in a)
        late=sum(x['correct'] for x in a)-ok
        bad=sum(x['excluded'] for x in a)
        unsure=sum(x['width']>1 and not x['excluded'] for x in a)
        check(ok+bad+late+unsure==len(a))
        times=sorted(x['after_start'] for x in a if x['mid'])
        by_arm[arm]=dict(n=len(a),timely=ok,late=late,excluded=bad,uncertain=unsure,
                         delivered_in_250=sum(x['lag']<LIMIT for x in a),
                         before_commit=sum(x['before_commit'] for x in a),
                         before_commit_hit=sum(x['before_commit_hit'] for x in a),
                         delivered=sum(x['delivered'] for x in a),
                         updates=len(times),updated_timely=sum(x['mid'] and x['delivered'] for x in a),
                         reduced=sum(x['reduced'] for x in a),
                         supported_reduction=sum(x['supported_reduction'] for x in a),
                         median_after_start_ns=median(times) if times else None,
                         p95_after_start_ns=times[(95*len(times)+99)//100-1] if times else None,
                         thresholds=bool(a) and ok*5>=4*len(a) and bad*20<=len(a))
    return by_arm


def group(rows):
    q={code:table([r for r in rows if r['truth']==code]) for code in ALL}
    subset=[r for r in rows if r['truth'] in ('q3','q5')]
    contrast=dict(n=len(subset),**{m:sum(r['judged'][m]['focus'] for r in subset)
                                   for m in (*ARMS,*METHODS)})
    return dict(total=table(rows),truth=q,only_q3_q5=contrast,
                median_duration_ns=median(r['duration'] for r in rows),
                median_preliminary_ns=median(r['preliminary'] for r in rows),
                mismatch=table([r for r in rows if r['truth']!='q0']),
                changed=table([r for r in rows if r['truth']!='q0' and r['changed']]),
                columns=dict(Counter(r['columns'] for r in rows)),
                passes={a:all(q[k][a]['thresholds'] for k in ALL) for a in (*ARMS,*METHODS)})


def summary(mode):
    rows=replay(mode)
    selected=[r for r in rows if r['chosen']]
    data=dict(group(rows),selected=group(selected),control=group([r for r in rows if not r['chosen']]))
    if mode=='full':
        data['fault']={f:group([r for r in selected if r['fault']==f]) for f in FAULTS}
        data['cells']={f+str(n):group([r for r in selected if r['fault']==f and r['length']==n])
                       for f in FAULTS for n in (1,32)}
    return data


if __name__=='__main__':
    data={name:summary(name) for name in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures, SQL journals, both receipt cuts and final states.')
    print(data['full']['passes'])
