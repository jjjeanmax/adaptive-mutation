"""432B post-hoc bounds and a conservative application-level decision rule.

No diagnosis of an attack, grant, protection action or use of a future change flag.
"""
from collections import Counter, defaultdict
from fractions import Fraction
from math import ceil
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from external418 import bounds, verify_bounds
from verify432b import expected, check


def necessary_under_changes(own, peer, stored):
    """Two interchangeable subscribers. A late cancellation of both is possible.

    The only other transitions are identity and swapping the slots.
    The summary cannot be deleted. A late grant to a new subscriber, or
    cancelling just one of two, would violate this model.
    """
    if any(v is not True and v is not False and v is not None for v in (own,peer,stored)):
        raise ValueError('invalid snapshot')
    if stored is True or (own is not None and own is peer):
        return False
    return None


def exhaustive():
    for view in product((False,True,None), repeat=3):
        possible = set()
        for own,peer,stored in product((False,True),repeat=3):
            if all(a is None or a is b for a,b in zip(view,(own,peer,stored))):
                for i,j in [(own,peer),(peer,own),(False,False)]:
                    possible.add(bool(i and not j and not stored))
        check(necessary_under_changes(*view) is (next(iter(possible)) if len(possible)==1 else None))
    verify_bounds()


def optimum(groups):
    # First compute the exact integral frontier for a fixed decision per key.
    pairs = list(map(tuple,groups.values()))
    result = bounds(pairs)
    # Optimistic relaxation: distinguish even individual copies of an otherwise
    # identical group, provided its positive:negative ratio is preserved.
    # Fractional group selections are allowed. Round the optimistic hits down.
    # Taking cheapest units first is optimal for the positive-only target.
    neg, pos = result['n_out'], result['n_in']
    cost = Counter()
    for x,y in pairs:
        if y:
            cost[Fraction(x,y)] += y
    check(sum(cost.values())==pos)
    errors = 0
    hits = 0
    by_target = None
    maximum = 0
    for rate,n in sorted(cost.items()):
        for _ in range(n):
            hits += 1
            errors += rate
            if errors <= neg//20:
                maximum = hits
            if hits==result['in_target']:
                by_target = ceil(errors)
    check(result['best_in']<=maximum and by_target is not None)
    return dict(frontier=result, negative_budget=neg//20, positive_budget=pos//20,
                positives_by_cost={str(k):v for k,v in sorted(cost.items())},
                optimistic_hits=maximum, false_positives_for_target=by_target)


def compute():
    doc = json.loads((HERE/'results432b.json').read_bytes())
    check(doc['seal']==json.loads((HERE/'seal432b.json').read_bytes()))
    conditions = ('base','swap_before','cancel_before','swap_after','cancel_after')
    all_cases = list(product(range(4),range(4),range(2),conditions,conditions,range(4)))
    hist = defaultdict(lambda:defaultdict(lambda:[0,0]))
    audit = defaultdict(Counter)
    for block,case in product(range(4),all_cases):
        c,s,stored,x,z,loss = case
        (copy,pending,exists,_,_),views,labels = expected(case,block)
        # This hypothetical enlarged history can even distinguish a recorded
        # early change of subscriptions from an identical current snapshot.
        past = z if z.endswith('before') else 'unchanged_so_far'
        for w,((view,forecast),truth) in enumerate(zip(views,labels,strict=True)):
            actual = truth[2]
            label = int(actual)
            mode = 'loss'+str(loss)
            for tag in ('all',mode):
                hist[tag+'/view'][view][label] += 1
                hist[tag+'/enhanced'][(s,pending,stored,w,past)][label] += 1
                value = necessary_under_changes(*view[1:])
                check(value is None or value is actual)
                audit[tag].update(n=1,positive=label,negative=1-label,
                                  yes=int(value is True),no=int(value is False),
                                  abstain=int(value is None),wrong=int(forecast[2] is not None
                                  and forecast[2] is not actual))
    results = {k:optimum(data) for k,data in hist.items()}
    for tag,a in audit.items():
        joint = doc['counts'][tag+'/necessary/joint']
        check(all(joint[k]==a[k] for k in ('n','positive','wrong')))
        check(a['yes']==0 and a['no']+a['abstain']==a['n'])
        for key in ('view','enhanced'):
            front = results[tag+'/'+key]['frontier']
            check((front['n_in'],front['n_out'])==(a['positive'],a['negative']))
    return dict(observations=doc['seal']['observations'],bounds=results,conservative=dict(audit))


if __name__=='__main__':
    exhaustive()
    data = compute()
    path = HERE/'limit432b.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(sys.argv[1:]==[])
    check(json.loads(path.read_bytes())==data)
    for k,item in sorted(data['bounds'].items()):
        v = item['frontier']
        print(k, v['best_in'], v['max_in_if_out'],item['optimistic_hits'],
              item['false_positives_for_target'], item['positives_by_cost'])
    print(data['conservative'])
