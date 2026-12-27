"""Audit 231B with worker journals, independent of observer implementation."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sys


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
LOCK = 'aad6a09e974789a34c462d04f40cef4fcd2281d0b20a586f19571cec181db275'
SLA = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent numeric or lifecycle record')


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def load():
    src = HERE / 'records231b.json'
    check(digest(src) == LOCK)
    doc = json.loads(src.read_bytes())
    files = (HERE / 'PLAN231B.md', HERE / 'live231b.py', LAB / 'phase_request_runtime_exit231b.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    check(doc['pins'] == {p.name: digest(p) for p in files})
    return doc['rows']


def ordered(*stamps):
    check(all(type(t) is int and t > 0 for t in stamps) and list(stamps) == sorted(stamps))


def summary(seq):
    a = sorted(seq)
    n = len(a)
    return dict(n=n, median2=a[n // 2] + a[(n-1) // 2], p95=a[(95*n-1) // 100],
                maximum=a[-1])


def audit(rows):
    plan = list(product(range(2), repeat=4)) * 4
    Random(231).shuffle(plan)
    counts, durations = defaultdict(Counter), defaultdict(list)
    threads = set()
    for row, pattern in zip(rows, plan, strict=True):
        check(tuple(row['plan']) == pattern)
        first, fail, again, delayed = pattern
        other = 1 - first
        mode = 'delayed' if delayed else 'immediate'
        workers = row['workers']
        check(len(workers) == 3)
        check(workers[first][0] == workers[2][0] != workers[other][0])
        one, two = row['stages']
        issued = row['released'], one[0], two[0]
        bound = row['bound']
        renewed = row['renewal']
        ordered(bound, issued[0], renewed, row['replay'], issued[1], issued[2], row['end'])
        check(row['duplicate'] == 0)
        for i, stop, error in zip((first, 2, other), issued, (fail, again, 0), strict=True):
            thread, start, blocks, value, final, last, result, joined = workers[i]
            check(type(thread) is int and thread in (0, 1))
            threads.add(thread)
            ordered(start, renewed if i == 2 else bound, stop, final, last, row['end'], joined)
            check(type(blocks) is int and blocks >= 3 - error)
            check(value == blocks * 32896 and result == (-1 if error else value))
        check(workers[2][1] > workers[first][5])
        check(workers[other][4] > one[2][-1][-1] and workers[2][4] > row['overlap'][-1][-1])
        receipts = {}

        def receive(trace, i, start):
            if not trace:
                return start
            who, observed, pulled, at = trace
            check(who == i and i not in receipts)
            ordered(start, pulled)
            ordered(workers[i][5], observed, pulled)
            if at is not None:
                ordered(pulled, at)
                receipts[i] = at
            if i == first:
                check(observed <= workers[2][1])
                check((pulled > renewed) if delayed else (pulled < workers[2][1]))
            return at if at is not None else pulled

        def verify(checks, order, start, stop):
            for entry, target in zip(checks, order, strict=True):
                i, base, old_mask, base_at, status, mask, at = entry
                check(i == target and (base, old_mask) == ('unknown', 8))
                ordered(start, base_at, at, stop)
                start = at
                done = status == 'completed'
                check((status, mask) in (('completed', 63), ('unknown', 8)))
                if done:
                    check(i in receipts and receipts[i] < at)
                if i not in receipts and at < workers[i][4]:
                    counts['active_reviews'].update(n=1, withdrawn=int(done))
                if i in receipts and receipts[i] < at:
                    counts['after_receipt'].update(n=1, retained=int(not done))

        start = receive(row['receipt'], first, renewed if delayed else issued[0])
        verify(row['initial'], [first, other], start,
               row['replay'] if delayed else workers[2][1])
        verify(row['overlap'], [2, other, first], row['replay'], issued[1])
        for stage, i, j, stop in ((one, 2, other, issued[2]), (two, other, 2, row['end'])):
            start = receive(stage[1], i, stage[0])
            verify(stage[2], [i, first, j], start, stop)
        for name, entries in [('renewed', [row['overlap'][0]]),
                              ('neighbor', [row['initial'][1], row['overlap'][1], one[2][2]])]:
            counts['active_' + name].update(n=1, withdrawn=int(any(x[4] == 'completed' for x in entries)))
        for role, entry, error in (('first', row['initial'][0], fail),
                                   ('replacement', one[2][0], again),
                                   ('neighbor', two[2][0], 0)):
            i, _, _, _, status, _, at = entry
            delay = at - workers[i][5]
            check(delay >= 0)
            done = status == 'completed'
            timely = done and 0 < delay < SLA
            outcome = 'failure' if error else 'normal'
            for key in ('all', role, mode, outcome, role+'/'+mode, role+'/'+outcome,
                        role+'/'+mode+'/'+outcome):
                counts[key].update(n=1, baseline=0, withdrawn=int(done), timely=int(timely))
                if done:
                    durations[key].append(delay)
            if done:
                durations['delivery_to_check'].append(at - receipts[i])
    check(threads == {0, 1})
    return dict(source=LOCK, script=digest(Path(__file__)), sessions=len(rows),
                threads=len(threads), counts=dict(counts), corporate=None,
                ns={k: summary(v) for k, v in durations.items()})


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = audit(load())
    path = HERE / 'score231b.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n')
    check(result == json.loads(path.read_bytes()))
    print(digest(path))
