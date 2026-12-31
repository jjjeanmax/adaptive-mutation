"""Cross-check fixed policy from raw service logs, not the optimization code."""
from collections import Counter
import gzip
import json
from pathlib import Path


D = Path(__file__).resolve().parent
BASE = D / 'consumer69/full'


def check(ok):
    if not ok:
        raise ValueError('inconsistent budget check')


def stream(key):
    with gzip.open(BASE / (key + '.jsonl.gz')) as f:
        yield from map(json.loads, f)


def crosscheck():
    data = json.loads((D / 'budget410.json').read_bytes())
    bounds = json.loads((D / 'result354.json').read_bytes())['bounds']
    with gzip.open(BASE / 'plan.json.gz') as f:
        sides = json.load(f)['lanes']
    phase = [[] for _ in range(6)]
    hits = Counter()
    both = Counter()
    reads = zip(stream('budget'), stream('receiver'), stream('owner'), strict=True)
    total = primary = all_cost = 0
    for side, pair in zip(sides, stream('observed'), strict=True):
        a,b = pair['times']['owner'][:2]
        check(a < b < pair['times']['pair'][0])
        waits = {'instant':0, '1ms':10**6, '5ms':5*10**6, '6ms':6*10**6,
                 'owner':b-a, 'twice':2*(b-a), 'lost':None}
        for j, p in enumerate(pair['input']):
            budget, r, owner = next(reads)
            check(p['attempt'] == budget['attempt'] == r['attempt'] == owner['attempt'])
            recipient = p['accounts'][r['units'].index(1)]
            kind, = [idx for idx, tab in enumerate(r['rows'], 1) if tab]
            label = 0 if recipient == owner['chain'][0] else kind
            ask = p['destination'] in budget['eligible']
            check(p['destination'] == recipient and (ask or label == kind))
            left = min(r['start'], r['opened'] + 250000000) - r['prepared']['at']
            check(left > 0)
            total += 1
            all_cost += ask
            if j == side:
                primary += ask
                phase[label].append(left if ask else float('inf'))
            for name, dt in waits.items():
                if not ask or (dt is not None and left > dt):
                    both[name] += 1
                    if j == side:
                        hits[name, label] += 1
    check(next(reads, None) is None and total == 4320)
    check(primary == 1435 and all_cost == data['both_simple_calls'] == 2849)
    for name, trial in data['trials'].items():
        check([hits[name,i] for i in range(6)] == trial['fixed']['correct'])
        check(sum(trial['fixed']['calls']) == primary)
    limits = []
    for i, times in enumerate(phase):
        target = (len(times)*4+4)//5
        under = sorted(times, reverse=True)[target-1]
        check(sum(x > under for x in times) < target <= sum(x > under-1 for x in times))
        limits.append(under)
    # Replacing each query by abstention never increases exclusions.
    # Hence even an optimal no-query solution plus all timely q0 queries
    # falls short at 6 ms. These are upper bounds, not simultaneous optima.
    ceiling = {}
    for key in ('old', 'new'):
        ceiling[key] = hits['6ms', 0] + bounds[key]['max_routine']
        check(ceiling[key] < 576 and not data['trials']['6ms'][key]['feasible'])
    print('both tasks', dict(both))
    print('strict fixed-delay limits ns', limits, '6ms q0 ceilings', ceiling)


if __name__ == '__main__':
    crosscheck()
