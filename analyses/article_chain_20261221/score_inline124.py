"""Check both sides of each inline pair against the original workload."""
from hashlib import sha256
import json
from statistics import median
import sys

from score_use124 import HERE, locked
from verify_use124 import DUE, numbers, validate, unique, require


PIN = '18c901bd1336d354d40e7e13c6d2567956a56e220d3d29eff3f36c2f77f0a2ab'


def summarize(rows):
    def stats(x):
        values = sorted(x)
        return dict(median_ns=median(values), p95_ns=values[(95*len(values)-1)//100])
    return dict(pairs=len(rows), active_first=sum(x['first'] for x in rows),
                wins=sum(x['in_budget'] for x in rows),
                direct=sum(x['direct'] for x in rows),
                control=stats(x['control'] for x in rows),
                active=stats(x['active'] for x in rows),
                difference=stats(x['active']-x['control'] for x in rows),
                estimate=stats(x['cost'] for x in rows),
                remaining=stats(x['left'] for x in rows))


def verify_pairs(records, control):
    remaining = {row['id'][3]:row for row in control}
    require(len(remaining) == len(control), 'duplicate control')
    results = []
    for record in records:
        require(record.keys() == {'call','first','active','control','phases','union'}, 'fields')
        require(record['call'] in remaining, 'duplicate or unknown')
        row = remaining.pop(record['call'])
        first = record['first']
        require(type(first) is int and first in (0, 1), 'order')
        baseline, finish = numbers(record['control'], 2)
        cut, recv, decision, end = numbers(record['active'], 4)
        require(baseline <= finish and decision <= end, 'ordering')
        validate(dict(row, t=[0, cut, recv, decision, end],
                      phases=record['phases'], union=record['union']))
        hit = record['phases'] == [row['q']] and decision < DUE
        results.append(dict(n=row['n'], role=row['q'], first=first, active=end, control=finish,
                            left=finish-baseline, cost=decision-cut, direct=hit and decision<end,
                            in_budget=hit and decision-cut < finish-baseline))
    require(not remaining, 'incomplete')
    return results


def report():
    locked()
    data = (HERE / 'inline124.jsonl').read_bytes().replace(b'\r\n', b'\n')
    require(sha256(data).hexdigest() == PIN, 'inline record changed')
    control = [json.loads(line) for line in (HERE/'use124.jsonl').read_bytes().splitlines()]
    result = verify_pairs([json.loads(line, object_pairs_hook=unique)
                           for line in data.splitlines()], control)
    return dict(total=summarize(result),
                sizes={str(n):summarize([x for x in result if x['n'] == n]) for n in (4,256)},
                groups={f'{n}_q{q}':summarize([x for x in result if x['n']==n and x['role']==q])
                        for n in (4,256) for q in (0,3,5)},
                order={str(b):summarize([x for x in result if x['first']==b]) for b in (0,1)})


if __name__ == '__main__':
    score = report()
    if sys.argv[1:] == ['--verify']:
        require(score == json.loads((HERE/'inline124_result.json').read_text(encoding='utf-8')),
                'inline score mismatch')
        print('verified', score['total']['pairs'])
    else:
        print(json.dumps(score, indent=2, sort_keys=True))
