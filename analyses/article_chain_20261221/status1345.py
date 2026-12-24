"""Reconcile recorded deliveries only. A missing fifth step is never a negative outcome."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SIZES = dict(contrast26=480, ledger48=800, disagreement48=800, approval49=800, reservation=400)
PILOTS = {'pilot1': 'measured', 'pilot2': 'contrast/observed'}
LIMIT = 3_000_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent count, identity, record or timestamp')


def put(table, k, v):
    check(k not in table)
    table[k] = v


def key(row):
    return tuple(row['identity'][field] for field in ('session', 'task', 'operation'))


def recount(name):
    pilot = name in PILOTS
    expected = 80 if pilot else SIZES[name]
    folder = HERE / 'closed_loop' / (PILOTS[name] if pilot else name + '/observed')
    manifest = json.loads((folder / 'index.json').read_bytes())

    def read(stem):
        path = folder / (stem + '.jsonl')
        check(sha256(path.read_bytes()).hexdigest() == manifest[path.name])
        with path.open(encoding='utf-8') as stream:
            yield from map(json.loads, stream)

    service, receipts, starts, arrivals = {}, {}, {}, {}
    for r in read('service'):
        if r['kind'] == 'step':
            row = r['answer'] if pilot else r['answer']['row']
            put(service, (key(r), row['slot']), row)
    for r in read('recorder'):
        if r.get('kind') == 'receipt':
            put(receipts, (key(r), r['answer']['slot']), r)
    for call in read('calls'):
        r = call['reply']
        if r['kind'] == 'next':
            put(starts, key(r), call['sent'])
        elif r['kind'] == 'receipt':
            slot = (key(r), r['answer']['slot'])
            check(receipts[slot] == r and service[slot] == call['inputs']['observed'])
            check(call['sent'] <= call['arrived'])
            put(arrivals, slot, call['arrived'])
    check(arrivals.keys() == receipts.keys() == service.keys())
    check(len(arrivals) == 4 * len(starts) == 8 * expected)
    blocks, ages = defaultdict(dict), {}
    for r in read('truth'):
        if set(r) == {'seed'}:
            continue
        task = key(r)
        steps = [(task, step) for step in range(1, 5)]
        observed = [arrivals[k] for k in steps]
        check(starts[task] <= observed[0] and observed == sorted(observed))
        age = observed[-1] - starts[task]
        check(0 <= age < LIMIT)
        put(ages, task, age)
        answers = [receipts[k]['answer'] for k in steps]
        counts = [v['count'] for v in answers]
        check(counts == sorted(counts) and counts[-1] in ((0, 2, 3) if name=='pilot1' else (2, 3)))
        check(all((v['count'] == 3) is v['complete'] for v in answers))
        group = (r['policy'], r['block'], None if pilot else r['case'], r.get('link'))
        check(type(r['extra']) is bool)
        put(blocks[group], r['extra'], counts[-1])
    check(ages.keys() == starts.keys() and len(blocks) == expected)
    policies = defaultdict(Counter)
    for (policy, *_), pair in blocks.items():
        check(set(pair) == {False, True})
        policies[policy][str(pair[False]) + str(pair[True])] += 1
    return dict(by_policy=policies, max_ns=max(ages.values()),
                counts=sum(policies.values(), Counter()))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--include-pilots']))
    report = {name: recount(name) for name in SIZES}
    totals = sum((r['counts'] for r in report.values()), Counter())
    check(totals == {'33': 2718, '32': 418, '23': 132, '22': 12})
    if sys.argv[1:]:
        for name in PILOTS:
            report[name] = recount(name)
            totals.update(report[name]['counts'])
        check(report['pilot1']['counts'] == {'33':47, '32':13, '30':3, '23':2, '22':14, '00':1})
        check(report['pilot2']['counts'] == {'33':57, '32':23})
        check(sum(totals.values()) == 3440 and sum(n for k,n in totals.items() if k[1]!='3') == 484)
    print(json.dumps(dict(series=report, totals=totals), indent=2, sort_keys=True))
