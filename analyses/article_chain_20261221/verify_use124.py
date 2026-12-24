"""Reconstruct local table processing and observable alternatives without the estimator."""
from collections import Counter
from functools import lru_cache
from itertools import product
from pathlib import Path
import json
import sys


FIELDS = set('id n w r shared q reads out t phases union'.split())
ROLES = (0, 3, 5)
FACTORS = ((4, 256), (1, 4, 16), (1, 2), (0, 1))
SLOTS = tuple(product('ab', (1, 2)))
COLUMNS = {1: {15}, 4: set(range(4)), 16: set(range(16))}
SUPPLEMENT = {0: set(), 3: COLUMNS[4], 5: COLUMNS[16]}
DUE = 250_000_000


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def numbers(a, size=None):
    require(type(a) is list and (size is None or len(a) == size)
            and all(type(x) is int and x >= 0 for x in a), 'integer array')
    return a


@lru_cache(maxsize=2)
def subtotals(n):
    return tuple(sum((i + 1) * (1 + (17*i + 31*j + 7) % 251)**2
                     for i in range(n)) for j in range(16))


def validate(row):
    require(type(row) is dict and row.keys() == FIELDS, 'fields')
    require(type(row['id']) is list and len(row['id']) == 4, 'identity')
    sid, task, seq, call = row['id']
    require(all(type(s) is str and s.strip() for s in (sid, call))
            and type(seq) is int and (task, seq) in SLOTS, 'invocation')
    n, w, r, shared, q = numbers([row[k] for k in ('n', 'w', 'r', 'shared', 'q')])
    require(all(value in domain for value, domain in
                zip((n, w, r, shared, q), (*FACTORS, ROLES))), 'design')
    start, cut, receipt, decision, end = numbers(row['t'], 5)
    require(start <= cut <= receipt <= decision and cut <= end, 'clock')
    base = COLUMNS[w]
    parts = subtotals(n)
    work = [base] * r + ([SUPPLEMENT[q]] if q else [])
    require(numbers(row['out']) == [sum(parts[j] for j in cols) for cols in work],
            'processing result')
    reads = numbers(row['reads'], 16)
    visible = {j for j, count in enumerate(reads) if count}
    extra = [count - r * (j in base) for j, count in enumerate(reads)]
    requested = [int(j in SUPPLEMENT[q]) for j in range(16)]
    cached = shared and SUPPLEMENT[q] <= base
    require(extra == ([0] * 16 if cached else requested), 'column counts')

    # Replay from the same public observations for all roles. The observer does
    # not know whether the consumer reused data, even when reuse was possible.
    again = {j for j, count in enumerate(extra) if count}
    possible = [k for k in ROLES if SUPPLEMENT[k] == again
                or (not again and SUPPLEMENT[k] <= base)]
    covered = [k for k in ROLES if base | SUPPLEMENT[k] == visible]
    for field, expected in (('phases', possible), ('union', covered)):
        answer = numbers(row[field])
        require(answer == (list(range(6)) if decision >= cut + DUE else expected),
                field + ' mismatch')


def verify(rows):
    groups, calls = {}, set()
    for row in rows:
        validate(row)
        sid, task, seq, call = row['id']
        require(call not in calls, 'duplicate call')
        calls.add(call)
        factors = tuple(row[k] for k in ('n', 'w', 'r', 'shared'))
        fixed, tasks = groups.setdefault(sid, (factors, {}))
        require(factors == fixed and (task, seq) not in tasks, 'session conflict')
        tasks[task, seq] = row['q'], row['t'][0], row['t'][4]
    cells = Counter()
    for fixed, tasks in groups.values():
        require(len(tasks) == len(SLOTS), 'incomplete session')
        require(all(tasks[k, 1][2] <= tasks[k, 2][1] for k in 'ab'), 'task order')
        cells[fixed + tuple(tasks[s][0] for s in SLOTS)] += 1
    require(cells == Counter(product(*FACTORS, *([ROLES] * 4))), 'incomplete factorial')
    return dict(sessions=len(groups), calls=len(calls), answers=2*len(calls))


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), 'duplicate JSON field')
    return result


if __name__ == '__main__':
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('use124.jsonl')
    with source.open(encoding='utf-8') as stream:
        print(json.dumps(verify(json.loads(line, object_pairs_hook=unique) for line in stream)))
