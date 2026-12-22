"""Additional same-archive tests. Disclose the extra information and missing-link model."""
from collections import Counter, defaultdict
from copy import deepcopy
import argparse
import json

if __package__:
    from . import metrics as m, verify as v, observer as o
else:
    import metrics as m, verify as v, observer as o


def recover(identity, grants, worker, audit, tick):
    """Assume omission only for an empty list. No inference from a disputed debit."""
    original = o.estimate(identity, grants, worker, audit, tick)
    if not all(x['valid'] for x in original):
        return original
    permit = grants['reply']
    orders = {token:j for j in (0,1) for token in permit['tickets'][j]}
    views = worker['reply']['views']
    links = [view['seen'] for view in views]
    if all(links):
        return original
    directions = o.resolve(orders, [row or list(orders) for row in links])
    for i,paths in enumerate(directions):
        # Even if the remaining links exhaust all permissions on one route,
        # do not invent a positive observation for the missing operation.
        if links[i] and len(paths)==1:
            original[i]['directions'] = paths
            original[i]['phases']['joint'] = original[i]['phases']['separate'].copy()
    return original


def best(groups, target):
    """Minimum errors on the other class needed for at least target more singleton hits."""
    cost = {0:0}
    for size, penalty in groups:
        nxt = cost.copy()
        for hits, errors in cost.items():
            n = hits+size
            nxt[n] = min(nxt.get(n,errors+penalty),errors+penalty)
        cost = nxt
    return min(errors for n,errors in cost.items() if n>=target)


def conditional(rows, role='q2'):
    """On the first operation of 2 and 4, grant the observer even the exact debit route."""
    counts = defaultdict(Counter)
    for r in rows:
        if r['condition'] in (2,4) and r['previous'] is None:
            counts[r['history']][r['condition'],m.truth(r['current'])] += 1
    cost = [(g[4,role],g[2,'q0']) for g in counts.values() if g[4,role] and g[2,'q0']]
    n = sum(g[4,role] for g in counts.values())
    ordinary = sum(g[2,'q0'] for g in counts.values())
    overlap = sum(x for x,y in cost)
    target = max(0,(4*n+4)//5 - (n-overlap))
    return dict(n=n,ordinary=ordinary,overlap=overlap,required_overlap=target,
                groups=[dict(target=k[0],ordinary=k[1],count=v) for k,v in sorted(Counter(cost).items())],
                minimum_ordinary_exclusions=best(cost,target),ordinary_cap=ordinary//20)


def analyze(logs, frozen):
    pairs = v.validate(logs,frozen)
    projected, oracle = deepcopy(pairs),deepcopy(pairs)
    delta = Counter()
    for j,p in enumerate(logs['predictions']):
        identity = {k:p[k] for k in ('session','version','tasks','ops')}
        a,b,c = logs['calls'][j*5:j*5+3]
        active = recover(identity,a,b,c,p['tick_ns'])
        for i,row in enumerate(active):
            lane = projected[j]['lanes'][i]
            if lane['phases']['joint']!=row['phases']['joint']:
                delta[str(projected[j]['condition'])] += 1
            lane.update(directions=row['directions'],phases=row['phases'])
            # Deliberately noncausal upper-information comparator only.
            w = oracle[j]['lanes'][i]
            w['directions'] = [w['actual']]
    def totals(rows):
        out = Counter()
        for pair in rows:
            for lane in pair['lanes']:
                answers = lane['phases']['joint']
                out['correct'] += answers==[m.truth(lane)]
                out['excluded'] += m.truth(lane) not in answers
                out['ambiguous'] += len(answers)>1
                out['route_correct'] += lane['directions']==[lane['actual']]
                out['route_wrong'] += len(lane['directions'])==1 and lane['actual'] not in lane['directions']
        return dict(out)
    rows = list(m.observations(m.index(oracle)))
    subset = [r for r in rows if r['condition'] in (2,4)]
    return dict(sha256=v.PIN,scope='post-hoc simulation only; no new timing or field evidence',
                baseline=totals(pairs),empty_link=totals(projected),changed_by_condition=dict(delta),
                ideal_route=dict(using_current=m.bound(rows,False),using_history=m.bound(rows,True),
                    both_conditions=m.bound(subset, True),
                    first_by_phase={q:conditional(rows,q) for q in m.PHASES[1:]}))


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    result = analyze(*v.read(v.ROOT/'measured'))
    if args.verify:
        v.same(result,json.loads((v.ROOT/'sensitivity.json').read_bytes()))
        print('OK missing links and upper-information comparison')
    else:
        print(json.dumps(result,sort_keys=True,indent=2))
