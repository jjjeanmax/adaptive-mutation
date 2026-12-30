"""Paired descriptive checks only. The future control trajectory is NOT a feature."""
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def summarize(use, all_rows):
    intact = ('first', 'later', 'unused')
    pairs = use['direct_and_phase']
    if set(pairs) != {'_'.join(j) for j in product(intact, repeat=2)}:
        raise ValueError('incomplete cross table')
    result = {}
    for i, j in product((False, True), repeat=2):
        part = [r for k, r in pairs.items()
                if tuple(label != 'unused' for label in k.split('_')) == (i, j)]
        result[(i, j)] = {f:sum(r[f] for r in part) for f in
                          ('n','different','direct','phase','direct_only','phase_only')}
    if any(r['direct']-r['phase'] != r['direct_only']-r['phase_only'] for r in result.values()):
        raise ValueError('outcomes')
    expected = all_rows['all']
    for k, target in [('n',expected['n']), ('phase',expected['by_phase'][0]),
                      ('direct',expected['by_outlet'][0])]:
        if sum(r[k] for r in result.values()) != target:
            raise ValueError('cohort')
    for j, name in enumerate(('by_outlet', 'by_phase')):
        r = use['rules'][name]
        used = sum(z['n'] for k,z in result.items() if k[j])
        if used != r['first']['n'] + r['later']['n']:
            raise ValueError('horizon')
        if sum(z['control'] for z in r.values()) != expected['none'][0]:
            raise ValueError('controls')
        yield name, (r['first']['n'], used, r['first']['control'] + r['later']['control'])
    for k, v in result.items():
        yield k, v
    for edge, counts in use['classification'].items():
        yield edge, {k:v['delayed'] for k,v in counts.items()}
    for k in ('address','path','key'):
        g = all_rows[k]
        yield k, (g['n'], {f:g[f][0] for f in ('none','address','path','key')})


if __name__ == '__main__':
    data = [json.loads((HERE / p).read_bytes()) for p in ('kt_use355.json','kt_scope.json')]
    for group, values in summarize(*data):
        print(group,values)
