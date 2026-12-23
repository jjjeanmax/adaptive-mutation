"""Audit the sealed paired observations, then reconstruct roles after prediction."""
from collections import Counter
import gzip
import json
from pathlib import Path
from statistics import median
import sys

import run57 as trial
from reference56 import truth, _effect
from archive56 import as_recorded
from run57 import check,digest,wire,evaluate
from workflow_phase_review.task_transfer import ALL
METHODS = ('both','retained','hold')

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
FILES = ('plan.json','observed.jsonl','sender.jsonl','receiver.jsonl','finish.json')
PINS = {
    'smoke':'35b1dcbd2868f8e6fc05491c648cee8ad99e45d003762ef0ba5da5c4d370f4f5',
    'full':'3f62b75a0a9336beed133cad56e43e02a4aa125cf98a1d7867ef3e86aec4d9cf'
}


def records(mode):
    base = HERE/mode
    raw = {name:gzip.decompress((base/(name+'.gz')).read_bytes()) for name in FILES}
    head,end = [json.loads(raw[k+'.json']) for k in ('plan','finish')]
    check(digest(raw['plan.json'])==PINS[mode] and head['code']==as_recorded(trial.manifest(), 57))
    check(head['mode']==mode and head['utc_ns']<end['utc_ns'])
    check(end['observed']==digest(raw['observed.jsonl']))
    check(all(info['role']==k and info['resolution']>0 for k,info in head['guests'].items())
          and set(head['guests'])==set(trial.ROLES))
    plan = head['plan']
    check(len(plan)==(12 if mode=='smoke' else 640))
    check(Counter(map(wire,plan))<=Counter(map(wire,trial.grid())))
    def stream(name):
        return list(map(json.loads,raw[name+'.jsonl'].splitlines()))
    orders,posts,obs = map(stream,('sender','receiver','observed'))
    check(len(orders)==len(posts)==len(plan)*4 and len(obs)==len(plan)*6)
    latest = Counter()

    def timing(role,times):
        start,finish,guest_start,guest_finish=times
        check(all(type(t) is int for t in times))
        check(latest['local']<=start<=finish and latest[role]<=guest_start<=guest_finish)
        latest['local'],latest[role]=finish,guest_finish

    out=[]
    seen = set()
    for i,(j,change,fault,positions) in enumerate(plan):
        for part in (1,2):
            idx = 2*i+part-1
            r,close1,close2 = obs[3*idx:3*idx+3]
            for a in (r,close1,close2):
                check((a['index'],a['part'])==(i,part))
            for stage,role in zip(('grant','apply','predict'),trial.ROLES):
                timing(role,r['times'][stage])
            age = r['times']['predict'][1]-r['times']['grant'][0]
            for close,role in ((close1,'receiver'),(close2,'sender')):
                check(close['closed']==role)
                timing(role,close['times'])
            grants,results,prior=[],[],[]
            check(len(r['input'])==len(r['answers'])==2)
            offset = 2*idx
            for lane in (0,1):
                k = offset+lane
                order,post = orders[k],posts[k]
                s,work = order['scope'],post['operation']
                # The reserve must not enter the label. Validate it separately.
                posting = post.copy()
                hold = posting.pop('reservation')
                q = truth(order,posting)
                before = [int(a==order['journal'][0][2]) for a in s['accounts']]
                after = before[::-1] if part==2 and change=='accept' else before
                check(wire(hold)==wire(dict(scope=s,before=before,after=after)))
                check(s['part']==part and _effect(s,work)=='q'+str(j))
                delta = [y-x for x,y in zip(post['before'],post['after'])]
                check(s['nonce'] not in seen)
                seen.add(s['nonce'])
                if part==1:
                    ids = [s['key'][2],s['key'][3],s['key'][5],*s['accounts']]
                    if not lane:
                        ids += [*s['key'][:2],s['resource']]
                    check(len(set(ids))==len(ids) and not seen.intersection(ids))
                    seen.update(ids)
                else:
                    first = orders[k-2]
                    prev = first['scope']
                    prior.append(prev['nonce'])
                    check(dict(prev,nonce=s['nonce'],part=2)==s)
                    check(order['journal'][0]==first['journal'][0]
                          and post['before']==posts[k-2]['after']
                          and work['page']==posts[k-2]['operation']['page'])
                    check(('stay' if len(order['journal'])==1 else order['journal'][2][1])==change)
                    check(delta[positions[lane]]==1)
                check(s['key'][:2]==orders[offset]['scope']['key'][:2]
                      and work['page']==posts[offset]['operation']['page'])
                grants.append(dict(order,source='sender'))
                results.append(dict(scope=s,hold=hold,work=work,receiver=dict(order,source='receiver'),
                                    posting=dict(scope=s,delta=delta,product=work['product'])))
                message,answer=r['input'][lane],r['answers'][lane]
                prior_msg = obs[3*(idx-1)]['input'][lane] if part==2 else None
                check(wire(answer)==wire(dict(lab=evaluate(prior_msg,message,exercise=True),
                                             public=evaluate(prior_msg,message))))
                check(all(len(p)>1 for p in answer['public']['answers'].values()))
                phases=answer['lab']['answers']
                check(all(set(v)<=set(ALL) and v for v in phases.values()))
                out.append((part,fault,change,q,age,phases))
            check(wire(r['input'])==wire(trial.distort(grants,results,prior,fault if part==2 else 'clean')))
    for role in ('sender','receiver'):
        timing(role,end['reads'][role])
    return out, {k:digest(v) for k,v in raw.items()}

def summary(rows):
    check(len(rows)>0)
    n = len(rows)
    ages = [r[4] for r in rows]
    answer=dict(n=n,median_ns=median(ages),max_ns=max(ages),late=sum(t>=LIMIT for t in ages))
    for method in METHODS:
        correct = timely = excluded = uncertain = 0
        for _,_,_,q,age,phases in rows:
            values = phases[method]
            correct += values==[q]
            timely += values==[q] and age<LIMIT
            excluded += q not in values
            uncertain += len(values)>1
        check(correct+excluded+uncertain==n)
        answer[method]=dict(correct=correct,timely=timely,excluded=excluded,uncertain=uncertain,
                            passes=timely*5>=n*4 and excluded*20<=n)
    return answer


def transitions(rows):
    switched = [pair for i in range(0,len(rows),4)
                for pair in zip(rows[i:i+2],rows[i+2:i+4]) if pair[0][3]!=pair[1][3]]
    def success(row,method):
        return row[4]<LIMIT and row[5][method]==[row[3]]
    return dict(n=len(switched), **{m:sum(success(a,m) and success(b,m)
                                      for a,b in switched) for m in METHODS})


def report(mode):
    rows,sha = records(mode)
    second= [r for r in rows if r[0]==2]
    first = [r for r in rows if r[0]==1]
    result=dict(sha=sha, first=summary(first),second=summary(second),changes=transitions(rows))
    if mode=='full':
        for name,position,keys in (('per_role',3,ALL),('fault',1,trial.FAULTS),
                                   ('change',2,trial.MODES)):
            result[name]={k:summary([r for r in second if r[position]==k]) for k in keys}
        result['common']=summary([r for r in second if r[1] in trial.run56.FAULTS])
        result['passes']={m:all(result['per_role'][q][m]['passes'] for q in ALL) for m in METHODS}
        pairs = list(zip(second[::2],second[1::2]))
        disagree = [p for p in pairs if p[0][3]!=p[1][3]]
        result['opposite'] = dict(n=len(disagree),**{
            m:sum(all(r[4]<LIMIT and r[5][m]==[r[3]] for r in pair) for pair in disagree)
            for m in METHODS})
    return result


if __name__=='__main__':
    data = {m:report(m) for m in PINS}
    path = HERE/'result.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    check(wire(json.loads(path.read_bytes()))==wire(data))
    print('Replayed both captures and matched all outcomes, observations and time windows.')
