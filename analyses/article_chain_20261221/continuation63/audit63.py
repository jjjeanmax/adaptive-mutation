"""Reproduce the observed prefix, role journal and final SQL effects separately."""
from collections import Counter, defaultdict
from statistics import median
import gzip
import json
import sys
from run63 import (HERE, FAULTS, ROLES, ARMS, check, digest, wire, grid, history,
                   inputs, send, manifest, predict)

ALL = ['q'+str(i) for i in range(6)]
LIMIT = 250_000_000


def growth(effect):
    a,b=effect['before'],effect['after']
    check(len(a)==len(b)==5 and all(type(i) is int and i>=0 for i in a+b))
    v=[n-m for m,n in zip(a,b)]
    check(sorted(v)==[0,0,0,0,1])
    return v.index(1)+1


def observed_truth(rec,owner,accounts):
    """No prediction, input permission list, request, or plan is used here."""
    check(owner['attempt']==rec['attempt'] and len(rec['rows'])==5)
    check(rec['prior']['before']==[0]*5 and rec['prior']['after']==rec['effect']['before'])
    previous=growth(rec['prior'])
    current=growth(rec['effect'])
    k,body=rec['page']
    check(k==rec['attempt'][4] and k!=body)
    expected=[[k,len(k)],[k,1],[k,1],[k,'from_a_to_b'],[k,body]]
    for i,table in enumerate(rec['rows']):
        check(wire(table)==wire([expected[i]]*rec['effect']['after'][i]))
    u=rec['units']
    check(sorted(u)==[0,0,1] and all(type(x) is int for x in u))
    intended=accounts.index(owner['chain'][-1])
    recipient=u.index(1)
    return previous,current,recipient,('q0' if intended==recipient else ALL[current])


def semantic(p):
    """Only delivery semantics; random identifiers, order and clock values are not inputs."""
    rows=[]
    for e in p['events']:
        mine=e['attempt']==p['attempt']
        if e['source'] in ('route','budget'):
            v=tuple(sorted(p['accounts'].index(x) for x in e['value']))
        else:
            v=tuple(e['value'] or [])
        rows.append((mine,e['source'],e['version'],v))
    return p['accounts'].index(p['request']['destination']),tuple(sorted(rows))


def evidence(received):
    return Counter(wire({k:v for k,v in e.items() if k!='received'}) for e in received)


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
    for n,((old,new,initial,dest,fault),event) in enumerate(zip(plan,issued)):
        t,outputs=event['times'],event['outputs']
        check(event['index']==n and len(event['input'])==len(event['late'])==2)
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
            prior,current,user,truth=observed_truth(r,o,accounts)
            check((prior,current,user)==(a,b,dest) and p['cut']==cut and p['attempt']==r['attempt'])
            check(r['page']==ledgers['receiver'][2*n]['page'])
            check(t['pair'][2]<=r['ready']<=opened==r['opened'])
            check(opened+6_000_000<=r['start']<=r['finish']<=t['pair'][3])
            early,late=send(docs[i],docs[1-i],f)
            if f!='no_history':
                early.append(dict(attempt=keys[i],source='previous',version=1,
                                  value=[int(k==prior) for k in range(1,6)]))
            check(evidence(p['events'])==Counter(map(wire,early)))
            check(evidence(event['late'][i])==Counter(map(wire,late)))
            check(all(r['ready']<=e['received']<cut for e in p['events']))
            check(all(cut<=e['received']<=outputs[seq[0]]['received'] for e in event['late'][i]))
            judged={}
            for arm in ARMS:
                out=outputs[arm]
                ans=out['answers'][i]
                check(ans['attempt']==keys[i] and set(ans)=={'attempt','lab','public'})
                for side in ('lab','public'):
                    check(wire(ans[side])==wire(predict(p,arm,exercise=side=='lab')))
                    check(ans[side]['automatic_defender_action_authorized'] is False)
                pred=ans['lab']['phases']
                check(ans['public']['phases']==ALL and len(pred)>0 and set(pred)<=set(ALL))
                check(ans['lab']['reason']!='invalid')
                when=out['received']
                lag=when-opened
                right=pred==[truth]
                judged[arm]=dict(answer=pred,right=right,excluded=truth not in pred,
                                 timely=right and lag<LIMIT and when<r['start'],
                                 before=lag<LIMIT and when<r['start'],
                                 planned=right and lag<6_000_000,lag=lag,slot=seq.index(arm))
            result.append(dict(truth=truth,prior=prior,current=current,chosen=i==lane,
                               fault=f,changed=prior!=current,judged=judged,key=semantic(p),
                               preparation=t['pair'][0]-t['owner'][0]))
    for role in ROLES:
        timing(role,end['reads'][role])
    return result


def table(rows):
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
                         planned=sum(x['planned'] for x in a),before=sum(x['before'] for x in a),
                         delivered_in_250=sum(x<LIMIT for x in times),
                         median_ns=median(times) if times else None,
                         p95_ns=times[(95*len(times)+99)//100-1] if times else None,
                         thresholds=bool(a) and ok*5>=4*len(a) and bad*20<=len(a))
    return by_arm


def collapse(rows):
    groups=defaultdict(Counter)
    predictions=defaultdict(set)
    for row in rows:
        key=row['key']
        groups[key][row['truth']]+=1
        predictions[key].add(tuple(tuple(row['judged'][m]['answer']) for m in ARMS))
    check(all(len(x)==1 for x in predictions.values()))
    vector=Counter(tuple(c[k] for k in ALL) for c in groups.values())
    return dict(n=len(rows),groups=len(groups),mixed=sum(len(c)>1 for c in groups.values()),
                reachable=sum(max(c.values()) for c in groups.values()),
                distribution=[list(v)+[n] for v,n in sorted(vector.items())])


def evaluate(rows):
    q={code:table([r for r in rows if r['truth']==code]) for code in ALL}
    regular=[r for r in rows if r['truth']=='q0']
    mismatch=[r for r in rows if r['truth']!='q0']
    def binary(group):
        out={}
        for arm in ARMS:
            correct=wrong=uncertain=late=0
            for r in group:
                rec=r['judged'][arm]
                p=rec['answer']
                if 'q0' in p and len(p)>1:
                    uncertain+=1
                elif ('q0' in p)!=(r['truth']=='q0'):
                    wrong+=1
                elif rec['before']:
                    correct+=1
                else:
                    late+=1
            out[arm]=dict(n=len(group),correct=correct,wrong=wrong,uncertain=uncertain,late=late)
        return out
    return dict(total=table(rows),truth=q,regular=binary(regular),mismatch=binary(mismatch),
                continuation=table([r for r in mismatch if not r['changed']]),
                changed=table([r for r in mismatch if r['changed']]),
                mechanism=table(mismatch),groups=collapse(rows),mismatch_groups=collapse(mismatch),
                passes={a:all(q[k][a]['thresholds'] for k in ALL) for a in ARMS})


def summary(mode):
    rows=replay(mode)
    selected=[r for r in rows if r['chosen']]
    data=dict(evaluate(rows),selected=evaluate(selected),
              control=evaluate([r for r in rows if not r['chosen']]),
              preparation_median_ns=median(r['preparation'] for r in rows[::2]))
    if mode=='full':
        data['fault']={f:table([r for r in selected if r['fault']==f]) for f in FAULTS}
        data['matrix']={f'{i}>{j}':table([r for r in selected if (r['prior'],r['current'])==(i,j)
                                           and r['truth']!='q0'])
                        for i,j in product_indices()}
        data['order']={str(i):{m:table([r for r in rows if r['judged'][m]['slot']==i])[m]
                               for m in ARMS} for i in range(len(ARMS))}
        check(all(r['n']==72 for row in data['matrix'].values() for r in row.values()))
        check(all(len(set(cell[1:6]))==1 for cell in data['selected']['mismatch_groups']['distribution']))
    return data


def product_indices():
    return [(i,j) for i in range(1,6) for j in range(1,6)]


if __name__=='__main__':
    data={name:summary(name) for name in ('smoke','full')}
    path=HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures and every decision on the original cut.')
    print(data['full']['passes'])
