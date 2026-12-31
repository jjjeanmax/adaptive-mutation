"""Validate deadline deficits and post-hoc aggregates without accessing raw data."""
from math import isclose

from verify394 import read, verify, need


def gaps(table, arm):
    rows = []
    for q in range(6):
        x = table[f'{arm}/q{q}']
        n = x['n']
        target = (4*n + 4)//5
        need(5*target >= 4*n > 5*(target-1))
        need(x['strict'] <= x['possible_strict'] <= min(x['common'], x['possible']))
        fields = ['strict', 'possible_strict', 'possible', 'common']
        rows.append([max(0, target-x[k]) for k in fields])
    return rows


def main():
    doc = read('results394')
    verify(doc, read('seal394r'))
    table = doc['totals']['all']
    for arm, expected in [('bounds', [90, 87, 57, 4]), ('bounds_loss', [95, 91, 59, 4])]:
        rows = gaps(table, arm)
        need([sum(col) for col in zip(*rows)] == expected)
        print(arm, 'deficits: strict, timing/control, local, comparable', rows)
    first, pooled, audit = [read(k) for k in ('primary395b', 'results395b', 'adjudication395c')]
    need(first['all'] == first['0'] == pooled['0'])
    for k, v in pooled['all'].items():
        if k == 'rarity':
            continue
        parts = [pooled[str(j)][k] for j in range(5)]
        for field in ('n', 'positives', 'tp', 'fp'):
            need(sum(p[field] for p in parts) == v[field])
        for field in ('matched', 'wins', 'ties', 'both_correct'):
            need(sum(p['pairs'][field] for p in parts) == v['pairs'][field])
        need(isclose(sum(p['brier']*p['n'] for p in parts), v['brier']*v['n']))
    m = audit['models']
    for k, v in m.items():
        n, pred, actual = map(sum, zip(*v['reliability']))
        need(n == 105303 and actual == 101 and 0 <= pred <= n)
        for t, f in [v['original'], *v['budgets'].values()]:
            need(0 <= t <= actual and 0 <= f <= n-actual)
        if k in pooled['all']:
            z = pooled['all'][k]
            need(v['original'] == [z['tp'], z['fp']])
            need(isclose(v['ap'], z['ap']) and isclose(v['brier'], z['brier']))
    for change, stats in audit['changes'].items():
        a, b = change.split('__')
        for i, size in enumerate((101, 105202)):
            need(sum(v[i] for v in stats.values()) == size)
            need(stats['kept'][i]+stats['lost'][i] == m[a]['original'][i])
            need(stats['kept'][i]+stats['added'][i] == m[b]['original'][i])
    print('Bank summaries, changes and calibration counts verified.')


if __name__ == '__main__':
    main()
