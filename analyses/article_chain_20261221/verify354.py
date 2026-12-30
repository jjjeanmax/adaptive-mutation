"""Second check: derive classes from source records, then use an integer solver."""
from collections import Counter, defaultdict
from pathlib import Path
import gzip
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify_limits68 import solve

BASE = HERE / 'consumer69/full'


def stream(key):
    with gzip.open(BASE / (key + '.jsonl.gz')) as f:
        yield from map(json.loads, f)


def main():
    report = json.loads((HERE / 'result354.json').read_bytes())['bounds']
    with gzip.open(BASE / 'plan.json.gz') as f:
        sides = json.load(f)['lanes']
    groups = {name: defaultdict(Counter) for name in ('old', 'new')}
    it = zip(stream('budget'), stream('receiver'), stream('owner'), strict=True)
    for i, pair in enumerate(stream('observed')):
        both = (next(it), next(it))
        j = sides[i]
        p = pair['input'][j]
        req, actual, assigned = both[j]
        if not req['attempt'] == p['attempt'] == actual['attempt'] == assigned['attempt']:
            raise ValueError('mismatched transaction')
        source = req['unit']
        slots = dict(req['mapping'])
        m = p['request']
        kind = 'absent'
        if m is not None:
            kind = ('foreign' if m['attempt'] != req['attempt'] else
                    'stale' if m['version'] != 2 else 'arrived')
        forwarded = slots[m['slot']] if kind == 'arrived' else None
        mechanism, = [idx for idx, tab in enumerate(actual['rows'], 1) if tab]
        recipient = p['accounts'][actual['units'].index(1)]
        label = 0 if recipient == assigned['chain'][0] else mechanism
        rel = {v: set() for v in p['accounts']}
        for key in ('eligible', 'budget', 'route'):
            for account in p[key]:
                rel[account].add(key)
        rel[p['destination']].add('target')
        if forwarded is not None:
            rel[forwarded].add('forwarded')
        for variant in ('old', 'new'):
            if variant == 'new':
                rel[source].add('original')
            # Here the actual kind independently checks the recorded preview type.
            k = (mechanism, kind, tuple(sorted(tuple(sorted(t)) for t in rel.values())))
            groups[variant][k][label] += 1
    if next(it, None) is not None:
        raise ValueError('extra transactions')
    for key, counts in groups.items():
        rows = list(counts.values())
        observed = (len(rows), solve(rows, rows, False), solve(rows, rows, False, routine=True),
                    solve(rows, rows, True))
        expected = report[key]
        if observed != (expected['groups'], expected['capped'], expected['max_routine'], None):
            raise ValueError((key, observed))
        print(key, observed)


if __name__ == '__main__':
    main()
