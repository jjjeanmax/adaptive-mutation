"""Counterfactual certificate for deterministic decisions on the frozen inputs.

The paired alternative is NOT another measurement. It preserves the plan
multiset, both ordered input streams (including opaque keys), and actual use.
"""
from collections import Counter
from copy import deepcopy
import gzip
import json
from pathlib import Path
import sys

from audit57 import HERE, check, records, truth, trial, wire, ALL, digest

DUAL = {'clean':'shared','shared':'clean','false_balance':'tail','tail':'false_balance'}
FLIP = {'cancel':'accept','accept':'cancel'}


def change(order, entry):
    # This alternative assignment must be valid at the sender before the
    # receiver's reserve changes. Neither downstream balance is altered.
    alt, p = deepcopy(order),deepcopy(entry)
    event = alt['journal'][2]
    event[1]=FLIP[event[1]]
    p['reservation']['after'].reverse()
    return alt,p


def count():
    verified,_ = records('full')
    def data(name):
        with gzip.open(HERE/'full'/(name+'.gz')) as f:
            return [json.loads(row) for row in f]
    plan = data('plan.json')[0]['plan']
    orders,posts,obs = map(data,('sender.jsonl','receiver.jsonl','observed.jsonl'))
    projected = []
    actual,possible,stable = Counter(),Counter(),Counter()
    changed = Counter()
    pairs = []
    for i,(code,outcome,fault,indices) in enumerate(plan):
        swapped = fault in DUAL
        other = DUAL.get(fault,fault)
        projected.append([code,FLIP[outcome] if swapped else outcome,other,indices])
        r = 4*i+2
        first,second = obs[6*i]['input'],obs[6*i+3]['input']
        prior = [x['message']['scope']['nonce'] for x in first]
        docs,work = [],[]
        for k in (r,r+1):
            order,post=orders[k],posts[k]
            if swapped:
                order,post = change(order,post)
            post=post.copy()
            held=post.pop('reservation')
            op,s=post['operation'],order['scope']
            check(held['before']==posts[k-2]['reservation']['after'])
            check(held['after']==(held['before'][::-1] if projected[-1][1]=='accept'
                                  else held['before']))
            check(order['journal'][0]==orders[k-2]['journal'][0])
            q = truth(order,post)
            p = verified[k][3]
            check(swapped==(p!=q))
            actual[p]+=1
            possible[q]+=1
            if swapped:
                check({p,q}=={'q0','q'+str(code)})
                changed[fault]+=1
            else:
                stable[p]+=2
            inp = [y-x for x,y in zip(post['before'],post['after'])]
            docs.append(dict(order,source='sender'))
            work.append(dict(scope=s,hold=held,work=op,receiver=dict(order,source='receiver'),
                             posting=dict(scope=s,delta=inp,product=op['product'])))
        alternate = trial.distort(docs,work,prior,other)
        check(wire(second)==wire(alternate))
        pairs.append(digest(wire([first,second])))
    check(Counter(map(wire,plan))==Counter(map(wire,projected)))
    totals=actual+possible
    limits={q:dict(measured=actual[q],alternative=possible[q],joint=totals[q],
                   fixed=stable[q],required=(totals[q]*4+4)//5,budget=totals[q]//20)
            for q in ALL}
    need=sum(x['required'] for x in limits.values())
    ceiling=sum(stable.values())+sum(x['budget'] for x in limits.values())
    check(need>ceiling)
    # A true q0 singleton on a changed pair excludes one of q1 through q5.
    q0_upper=stable['q0']+sum(limits[q]['budget'] for q in ALL if q!='q0')
    check(q0_upper<limits['q0']['required'])
    # Each world must meet each threshold separately. A correct singleton
    # on a changed case necessarily spends an exclusion in the other world.
    by_world = {}
    for label,local,other in (('observed',actual,possible),('alternative',possible,actual)):
        upper = sum(stable.values())//2 + sum(other[q]//20 for q in ALL)
        desired = sum((4*local[q]+4)//5 for q in ALL)
        max0 = stable['q0']//2 + sum(other[q]//20 for q in ALL if q!='q0')
        need0 = (4*local['q0']+4)//5
        check(upper<desired and max0<need0)
        by_world[label]=dict(upper=upper,required=desired,q0_upper=max0,q0_required=need0)
    return dict(measured=len(plan)*2,simulated=len(projected)*2,changed=changed,
                conditional=by_world,
                matched_envelopes=len(pairs)*2,stream=digest(wire(pairs)),
                joint_bounds=limits,total_required=need,total_upper=ceiling,q0_upper=q0_upper)


if __name__=='__main__':
    report=count()
    path = HERE/'twins.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    check(wire(report)==wire(json.loads(path.read_bytes())))
    print(report)
