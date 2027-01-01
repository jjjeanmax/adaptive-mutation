"""Aggregate checks for 442A-D. No access to the primary logs is necessary."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ('r04', 'r05', 'r06')


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def load(part):
    table = json.loads((HERE / ('results442'+part+'.json')).read_bytes())
    seal = json.loads((HERE / ('seal442'+part+'.json')).read_bytes())
    check(table['seal'] == seal and seal['blocks'] == 276)
    return table


def serial(doc):
    for method in doc['seal']['methods']:
        for name, row in doc['groups']['total'][method].items():
            for field, value in row.items():
                if field == 'meets':
                    check(value == (None if not row['n'] else
                                    5*row['min_h'] >= 4*row['n'] and 20*row['max_e'] <= row['n']))
                else:
                    check(value == sum(doc['groups'][s][method][name][field] for s in SOURCES))
        for src in (*SOURCES, 'total'):
            rows = doc['groups'][src][method]
            for prefix, total in (('q', 'all'), ('to_q', 'switch')):
                for field in rows[total]:
                    if field not in ('min_h', 'max_e', 'meets'):
                        check(rows[total][field] == sum(rows[prefix+str(i)][field] for i in range(6)))
    for k, row in doc['pairs']['total'].items():
        active = [s for s in SOURCES if k in doc['pairs'][s]]
        check(row['n'] == sum(doc['pairs'][s][k]['n'] for s in active))
        for i, (h, e) in enumerate(zip(row['both'], row['either'], strict=True)):
            check(0 <= h <= row['n'] - e <= row['n'])
            for field in ('both', 'either'):
                check(row[field][i] == sum(doc['pairs'][s][k][field][i] for s in active))


def intervals(doc):
    for name, row in doc['total'].items():
        for field, values in row.items():
            for i, v in enumerate(values):
                check(v == sum(doc[s][name][field][i] for s in SOURCES))
    for src in (*SOURCES, 'total'):
        for name, row in doc[src].items():
            n, hi = row['n']
            check(hi == n)
            for column in ('bound', 'union'):
                h = row[column]
                e = row['miss_'+column]
                check(0 <= h[0] <= h[1] <= row['available'][1] <= n)
                check(0 <= e[0] <= e[1] <= row['available'][1] <= n)
                check(row['safety_'+column] == [n - 20*v for v in reversed(e)])
                check(row['margin_'+column] == [5*v - 4*n for v in h])
                check(h[0]+e[1] <= n and h[1]+e[0] <= n)


if __name__ == '__main__':
    a, b, c, d = map(load, ('', 'b', 'c', 'd'))
    serial(a)
    serial(b)
    check(not a['checks']['r06']['pairs'])
    for src, tests in b['checks'].items():
        check(tests['gain'] > 0 and all(tests.values()))
    for method in ('marginal', 'combined'):
        intervals({s: c[s][method] for s in (*SOURCES, 'total')})
    intervals(d)
    for s in (*SOURCES, 'total'):
        for k, row in d[s].items():
            old = c[s]['combined'][k]
            check(row['n'] == old['n'] and row['available'] == old['available'])
            for col in ('bound', 'union', 'miss_bound', 'miss_union'):
                check(all(x <= y for x, y in zip(row[col], old[col], strict=True)))
        failed = {k for k, v in d[s].items() if min(v['margin_bound'][0], v['safety_bound'][0]) < 0}
        check(failed == {'first_q0', 'unresolved'})
    print('442 A-D: totals, phase tables, pair counts, interval nesting and decision criteria OK')
