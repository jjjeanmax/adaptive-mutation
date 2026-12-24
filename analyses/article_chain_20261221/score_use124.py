"""Locked, paired scoring of the local usage experiment."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from statistics import median
import json
import sys

from verify_use124 import verify, unique, DUE, ROLES

PIN = '5fb852bbe919b25a8e8fc57b6d4cb7a31d8eaf2d209dd89b06cc98e6f5cdcdbc'
HERE = Path(__file__).resolve().parent


def timely(row):
    start, _, _, decision, end = row['t']
    return decision < min(start+DUE, end)


def score(rows, name):
    hits = [x for x in rows if x[name] == [x['q']]]
    ontime = sum(map(timely, hits))
    excluded = sum(x['q'] not in x[name] for x in rows)
    return dict(correct=len(hits), timely=ontime, late=len(hits)-ontime,
                ambiguous=sum(len(x[name]) != 1 for x in rows),
                exclusions=excluded,
                passed=bool(rows) and 5*ontime >= 4*len(rows) and 20*excluded <= len(rows))


def compare(rows):
    a, b = score(rows, 'union'), score(rows, 'phases')
    def advantage(x):
        return int(x['phases'] == [x['q']]) - int(x['union'] == [x['q']])
    changes = Counter(advantage(x) for x in rows if timely(x))
    return dict(total=len(rows), union=a, counts=b, gains=changes[1], losses=changes[-1])


def bound(rows, counts):
    groups = defaultdict(Counter)
    for x in rows:
        footprint = tuple(x['reads']) if counts else tuple(map(bool, x['reads']))
        groups[x['w'], x['r'], footprint][x['q']] += 1
    return dict(keys=len(groups), mixed=sum(len(g) > 1 for g in groups.values()),
                max_correct=sum(max(g.values()) for g in groups.values()))


def elapsed(rows):
    def stats(i, j):
        times = sorted(x['t'][i]-x['t'][j] for x in rows)
        return dict(median_ns=median(times), p95_ns=times[(95*len(times)-1)//100])
    return dict(work=stats(4, 0), observed=stats(2, 1), estimation=stats(3, 2),
                from_start=stats(3, 0), receipt_after_or_at_end=sum(
                    x['t'][2] >= x['t'][4] for x in rows))


def report(rows):
    verified = verify(rows)
    groups = defaultdict(dict)
    for row in rows:
        sid, task, k, _ = row['id']
        groups[sid][task, k] = row
    changed = [g[task, 2] for g in groups.values() for task in 'ab'
               if g[task, 1]['q'] != g[task, 2]['q']]
    def concurrent(g, k):
        a, b = (g[c, k]['t'] for c in 'ab')
        return max(a[0], b[0]) < min(a[4], b[4])
    overlap = Counter(sum(concurrent(g, k) for k in (1, 2)) for g in groups.values())
    per = {}
    for n in (4, 256):
        for shared in (0, 1):
            matched = [x for x in rows if (x['n'], x['shared']) == (n, shared)]
            for q in ROLES:
                subset = [x for x in matched if x['q'] == q]
                per[f'rows{n}_reuse{shared}_q{q}'] = compare(subset)
    size = {}
    for n in (4, 256):
        subset = [x for x in rows if x['n'] == n]
        size[str(n)] = dict(**compare(subset), **elapsed(subset))
    return dict(verified=verified, calls=compare(rows), by_group=per, by_size=size,
                changes=compare(changed), changes_by_pair={
                    f'{q}-{p}': compare([g[t, 2] for g in groups.values() for t in 'ab'
                        if (g[t, 1]['q'],g[t, 2]['q']) == (q, p)])
                    for q in ROLES for p in ROLES if q != p},
                overlap_rounds={str(k): overlap[k] for k in (0, 1, 2)},
                ceiling_counts=bound(rows, True), ceiling_union=bound(rows, False),
                passed_groups=sum(cell['counts']['passed'] for cell in per.values()))


def locked():
    data = (HERE / 'use124.jsonl').read_bytes().replace(b'\r\n', b'\n')
    if sha256(data).hexdigest() != PIN:
        raise ValueError('record mismatch')
    return report([json.loads(line, object_pairs_hook=unique) for line in data.splitlines()])


if __name__ == '__main__':
    result = locked()
    if sys.argv[1:] == ['--verify']:
        if json.loads((HERE / 'use124_result.json').read_text(encoding='utf-8')) != result:
            raise ValueError('score mismatch')
        print('verified', result['verified'])
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
