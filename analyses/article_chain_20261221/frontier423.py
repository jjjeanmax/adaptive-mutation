"""Optimistic pause tradeoffs after scoring. Never select an operational cutoff here."""
from itertools import product
import json
from pathlib import Path


def check(ok):
    if not ok:
        raise ValueError('inconsistent slow stratum')


def cells(doc, target, by_version):
    groups = {}
    for block in doc['blocks']:
        if block['pace'] != 1:
            continue
        rows = block['counts']
        for k in (3, 4):
            r = rows.get(f'undecided/q{target}/{k}')
            if not r:
                continue
            check(r['n'] == r['stay'] + r['advance'] and not r['other'])
            key = (k, block['dwell'] if by_version else None)
            a, b = groups.get(key, (0, 0))
            groups[key] = (a + r['advance'], b + r['stay'])
    return list(groups.values())


def budgets(group):
    # Credit every correctly timed physical transition as if delivery and both
    # control clocks were free. Do not model suppression after an earlier error.
    results = set()
    for chosen in product((False,True),repeat=len(group)):
        results.add(tuple(sum(row[i] for row,yes in zip(group,chosen) if yes) for i in (0,1)))
    best = sorted((a,b) for a,b in results if not any(
        c >= a and d <= b and (c,d)!=(a,b) for c,d in results))
    return best


def main():
    doc = json.loads(Path(__file__).with_name('results423.json').read_bytes())
    for target in (4,5):
        row = doc['totals']['slow'][f'effect/q{target}']
        required = (4*row['n']+4)//5
        for split in (False,True):
            group = cells(doc,target,split)
            check(row['early']==row['strict'] and
                  row['early']+sum(a for a,b in group)==row['n'])
            result = [(row['strict']+a,b) for a,b in budgets(group)]
            cost = min(b for a,b in result if a>=required)
            print('q',target,'dwell class supplied',split,'cells',group,
                  'optimistic total, early errors',result,'min errors',cost)


if __name__ == '__main__':
    main()
