"""Reconstruct the two deterministic digests and audit the published counts.
Timing observations were transient. Only their accounting can be checked here.
"""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture396c import cases
from verify396 import read, verify

NAMES = ('summary', 'map', 'record', None)
ALL = tuple('q' + str(i) for i in range(6))
MASK = {'map': ('q0', 'q3'), 'record': ('q0', 'q5')}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(x):
    return sha256(json.dumps(x, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def classes(values):
    bins = defaultdict(set)
    for i, v in enumerate(values):
        bins[v].add(i)
    return {frozenset(s) for s in bins.values()}


def identify(p, values):
    parts = classes(values)
    references = (p.category, p.group, range(24))
    return next((name for name, ref in zip(NAMES, references) if classes(ref) == parts), None)


def inspect(report, seal):
    require(report['seal'] == seal and seal['groups'] == 96, 'seal')
    schedule = list(product(range(12), range(2), range(4)))
    Random(396003).shuffle(schedule)
    reads, forecasts = [], []
    expected = defaultdict(lambda: Counter(n=0, right=0, wrong=0, unknown=0))
    for seed, style, kind in schedule:
        p = cases(seed, style, kind)
        pair = list(zip(p.prior, p.current, strict=True))
        after = cases(seed, style, (kind+1) % 4)
        post = identify(p, zip(after.prior, after.current, strict=True))
        joint = identify(p, pair)
        require(joint == NAMES[kind] and post == NAMES[(kind+1) % 4], 'catalog')
        single = identify(p, p.current)
        require(len(set(pair)) == len(set(p.prior))*len(set(p.current)), 'sizes')
        size = {2: 'summary', 4: 'map', 24: 'record'}[len(set(pair))]
        reads.append([(i, *v) for i, v in enumerate(pair)])
        forecasts.append([(v, MASK.get(v, ALL), False)
                          for v in (single, None, None, None, joint)])
        for k, v in dict(current=single, joint=joint, product=size, version=None,
                         missing=None, notice=None, silent=joint).items():
            truth = post if k in ('notice', 'silent') else joint
            outcome = 'unknown' if v is None else ('right' if v == truth else 'wrong')
            for g in ('all', str(truth)):
                expected[k+'/'+g].update(['n', outcome])
    require(digest(reads) == seal['applied'], 'applied')
    require(digest(forecasts) == seal['forecasts'], 'forecasts')
    counts = report['counts']
    for k, row in expected.items():
        require(counts[k] == dict(row), k)
    for name in ('prepared', 'online'):
        rows = {k.split('/')[1]: v for k, v in counts.items() if k.startswith(name+'/')}
        require(rows['first']['n'] == 96 and rows['all']['n'] == 2304, name)
        for key in rows['all']:
            total = rows['all'][key]
            require(total == sum(rows[str(g)][key] for g in NAMES), (name, key))
            require(total == rows['first'][key] + rows['later'][key], (name, key))
        for g, row in rows.items():
            n = row['n']
            require(row['permitted'] == n and row['unique'] == row['excluded'] == 0, g)
            require(row['right'] == row['defined'] and 0 <= row['right'] <= n, g)
            require(0 <= row['strict_right'] <= min(row['strict'], row['right']), g)
            require(0 <= row['strict'] <= min(row['own'], row['rel'], row['absolute']), g)
            require(max(row['own'], row['rel'], row['absolute']) <= n, g)
        require(rows['first']['strict_right'] == 0 and rows['first']['right'] == 72, name)
    for key, row in report['ns'].items():
        n = 96 if '_first_' in key or key.endswith('_preparation') else 2304
        require(row['n'] == n and 0 <= row['median'] <= row['p95'], key)
    return len(expected)


if __name__ == '__main__':
    a = verify(read('results396'), read('seal396'))
    require(a['ceiling_pooled']['max_hits'] == 10 and a['ceiling_by_work']['max_hits'] == 4,
            'ceiling')
    require(a['totals']['full']['timely_order'] == 207, 'delivery')
    checked = inspect(read('results396c'), read('seal396c'))
    print('396 groups:', a['groups'], '396C deterministic tables:', checked,
          'matched both digests and timing totals')
