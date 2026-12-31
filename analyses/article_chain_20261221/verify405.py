"""Internal consistency of the one-shot aggregate tables, not a reconstruction."""
from pathlib import Path
import json
from itertools import product
from random import Random

ROOT = Path(__file__).resolve().parent


def read(name):
    return json.loads((ROOT / name).read_bytes())


def check(ok, *message):
    if not ok:
        raise ValueError(message)


def verify():
    doc = read('results405.json')
    seal = read('seal405.json')
    blocks = doc['blocks']
    check(doc['seal'] == seal and len(blocks) == seal['blocks'] == 12)
    check(seal['program'] == '63416c87f3b1f25080794179178164da77b2bc0e')
    check(seal['observations'] == 'ab22cea536a2ce05b67ba802afee3135611f4391e76a25a78de2b98ce1ec6b74')
    check(seal['calibration'] == read('seal369.json')['tables'])
    design = list(product(range(2), range(2), (1, 3, 5)))
    Random(405).shuffle(design)
    check(design == [(b['pace'], b['dwell'], b['level']) for b in blocks])
    totals = doc['totals']
    full = totals['all']
    cells = {f'cell{i}{j}' for i, j in product(range(2), repeat=2)}
    check(cells | {'all'} == set(totals))
    for group, rows in totals.items():
        subset = [b for b in blocks if group in ('all', f"cell{b['pace']}{b['dwell']}")]
        for k, row in rows.items():
            for field, v in row.items():
                check(type(v) is int and v >= 0, group, k, field)
                if group == 'all' and (k.endswith('/q2') or k.startswith('delta/')):
                    check(v == sum(totals[cell].get(k, {}).get(field, 0) for cell in cells), k, field)
                if k.endswith('/q2') and field in ('n','strict','own','excluded','premature','possible_strict'):
                    check(v == sum(b['counts'].get(k, {}).get(field, 0) for b in subset), group, k, field)
    check(full['delivery'] == dict(late=0, n=46, routine=0))
    check(not any(k.startswith('outside/') for k in full))
    for loss in ('', '_loss'):
        base = 'base' + loss
        for arm in ('base','common','version','suffix','stale','open'):
            name = arm + loss
            for q in range(6):
                r = full[f'{name}/q{q}']
                ref = full[f'{base}/q{q}']
                check(r['n'] == ref['n'] and (q == 2 or r == ref), name, q)
                check(r['strict'] <= r['possible_strict'] <= min(r['possible'], r['common']) <= r['n'])
                check(r['strict'] <= min(r['absolute'], r['relative']) <= max(r['relative'],r['absolute'])
                      <= r['own'] <= r['exact'] <= r['n'] - r['missing'] - r['excluded'])
                check(r['timely_excluded'] <= r['excluded'] and r['own'] + r['timely_excluded'] <= r['possible'])
            r = full[name+'/q2']
            for field in r:
                check(r[field] == sum(full[name+'/'+x][field] for x in ('cold','warm')), name, field)
            issued = full['issued/'+name+'/q2']
            check(issued['n'] >= r['early'] and not issued['routine'] and not issued['late'])
            check(issued['premature'] == issued['excluded'])
            check(arm == 'stale' or not issued['premature'])
            for g, rows in totals.items():
                d = rows['delta/'+name]
                a, b = rows[base+'/q2'], rows[name+'/q2']
                check(b['strict'] - a['strict'] == d['gained'] - d['lost'], g, name)
                check(b['excluded'] - a['excluded'] == d['added_exclusion'] - d['removed_exclusion'], g, name)
                check(d['lost'] == d['added_exclusion'] == 0)
            for delay in (30,250):
                shifted = full[f'lag/{delay}/'+name]
                check(shifted['n'] == r['n'] and shifted['strict'] <= shifted['own'] <= r['n'])
                check(shifted['strict'] == (r['strict'] if delay == 30 else 0))
            print(name, 'strict', r['strict'], '/', r['n'], 'excluded', r['excluded'])
        for arm in (base,'suffix'+loss):
            print(arm, 'all transitions',
                  [sum(full[f'{arm}/q{q}'][field] for q in range(6))
                   for field in ('strict', 'n', 'excluded')])


if __name__ == '__main__':
    verify()
