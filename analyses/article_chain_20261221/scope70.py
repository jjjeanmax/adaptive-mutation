"""Post hoc check of the receiver split in REPORT70. No refit or new trials."""
from collections import Counter

from recount70 import ALL, ARMS, CASES, load, require


def counts(rows, arm='reread'):
    totals = Counter()
    for row in rows:
        options = row['answers'][arm]['phases']
        require(options and len(set(options)) == len(options) and set(options) <= set(ALL))
        if row['truth'] not in options:
            totals['excluded'] += 1
            if row['due'] and len(options) == 1:
                totals['wrong_due'] += 1
        elif len(options) > 1:
            totals['ambiguous'] += 1
        else:
            totals['timely' if row['due'] else 'late'] += 1
    n = len(rows)
    require(n == sum(totals[k] for k in ('timely', 'late', 'ambiguous', 'excluded')))
    return (n, totals['timely'], totals['late'], totals['ambiguous'],
            totals['excluded'], totals['wrong_due'])


def main():
    rows = [r for r in load('full') if r['selected']]
    index = {r['id']: r for r in rows}
    require(len(index) == len(rows) == 2880)
    inside = [r for r in rows if not r['outside']]
    outside = [r for r in rows if r['outside']]
    require(counts(outside) == (970, 734, 236, 0, 0, 0))
    require(counts(inside) == (1910, 198, 47, 1405, 260, 190))
    print('n, timely, late, ambiguous including truth, excluded, timely wrong singleton')
    for arm in ARMS:
        a, b = counts(inside, arm), counts(outside, arm)
        require(tuple(x + y for x, y in zip(a, b)) == counts(rows, arm))
        print(arm, 'inside', a, 'outside', b)
    for field, categories in [('truth', ALL), ('state', CASES)]:
        for label in categories:
            group = [r for r in inside if r[field] == label]
            print('inside', label, counts(group))
    for row in inside:
        answer = row['answers']['reread']['phases']
        if row['state'] == 'fresh':
            require(answer == [row['truth']])
        elif row['state'] == 'shared':
            require(len(answer) == 1 and (row['truth'] == 'q0') != (answer == ['q0']))
        else:
            require(len(answer) == 2 and 'q0' in answer and row['truth'] in answer)
    routine = [r for r in inside if r['truth'] == 'q0']
    other = [r for r in inside if r['truth'] != 'q0']
    require(counts(routine) == (960, 92, 28, 720, 120, 88))
    require(counts(other) == (950, 106, 19, 685, 140, 102))
    first, second = index[1557], index[2274]
    require(first['key'] == second['key'] and first['tech'] == second['tech'] == ('sql', 1, 'a'))
    require([r['truth'] for r in (first, second)] == ['q0', 'q3'])
    require(all(r['due'] and r['answers']['reread']['phases'] == ['q0'] for r in (first, second)))


if __name__ == '__main__':
    main()
