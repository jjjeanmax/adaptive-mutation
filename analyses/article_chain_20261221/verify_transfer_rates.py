"""Second calculation from frozen records and receiver file lists. No trial imports."""
from collections import defaultdict, Counter
from fractions import Fraction
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02/workflow_phase_review/change_trial'
ARMS = ('control', 'declaration', 'prefix', 'agreement')


def require(ok):
    if not ok:
        raise ValueError('inconsistent transfer data')


def read(folder, name):
    return [json.loads(line) for line in (folder/(name+'.jsonl')).read_bytes().splitlines()]


def view(row):
    task = row['request']
    modes = row['decision']['methods']
    d = modes['declaration']['use']
    p = modes['prefix']['use']
    return {'base': (), 'declaration': (task['resource'], d), 'prefix': (task['resource'], p),
            'joint': (task['resource'], d, p)}


def verify():
    frequency = defaultdict(Counter)
    levels = defaultdict(Counter)
    used = set()
    results = {}
    predictions = 0
    for series in ('prefix', 'crossed'):
        folder = LAB / ('eve_'+series+'_measured')
        rows = read(folder, 'frozen')
        files = read(folder, 'stored')
        stored = {r['operation'] for r in files}
        final = {r['operation']: r for r in read(folder, 'final')}
        require(len(files) == len(stored) and len(rows) == len(final) and stored <= final.keys())
        groups = defaultdict(Counter)
        actual, available = Counter(), Counter()
        for row in rows:
            key = row['request']['operation']
            require(key not in used)
            used.add(key)
            ref = final[key]
            y = int(key in stored)
            require(bool(y) == (ref['parts'] == 3 and ref['use'] == 'retain'))
            served = int(ref['parts'] == 3 and ref['use'] == 'tally')
            arm = row['policy']
            ingroup = row['condition'].startswith('switch')
            actual[ingroup, arm, 'served'] += served
            actual[ingroup, arm, 'stored'] += y
            for name, signature in view(row).items():
                cell = frequency[name, signature]
                if series == 'crossed':
                    frozen = row['decision']['forecast'][name]
                    k, n = cell[1], sum(cell.values())
                    p = Fraction(k+1, n+2)
                    require((k, n, p) == (frozen['k'], frozen['n'], Fraction(frozen['p'])))
                    predictions += 1
                    if arm == 'control':
                        levels[name, p][y] += 1
                elif arm == 'control':
                    cell[y] += 1
            if arm == 'control':
                require(ref['parts'] == 3)
                feature = view(row)['joint']
                groups[feature][y] += 1
                for rule in ARMS:
                    if rule == 'control' or row['decision']['methods'][rule]['use'] == 'tally':
                        available[ingroup, rule, 'served'] += served
                        available[ingroup, rule, 'stored'] += y
        require(actual == available)
        if series == 'crossed':
            require(len(groups) == 18 and all(v[1] == v[0] > 0 for v in groups.values()))
        results[series] = dict(tasks=len(rows), full_files=len(stored), cells=len(groups),
                               best_fit=sum(max(v.values()) for v in groups.values()),
                               mixed=sum(len(v)==2 for v in groups.values()),
                               control_size=sum(sum(v.values()) for v in groups.values()),
                               policy_totals={arm: [sum(actual[g, arm, measure] for g in (True, False))
                                               for measure in ('served', 'stored')] for arm in ARMS})
    metrics = {}
    for model in ('base', 'declaration', 'prefix', 'joint'):
        bins = [(p, v) for (m, p), v in levels.items() if m == model]
        count = sum(v[1]+v[0] for _, v in bins)
        loss = sum(p*p*v[0] + (1-p)**2*v[1] for p,v in bins)
        deviation = sum(abs((v[0]+v[1])*p - v[1]) for p,v in bins)
        require(all(v[1] == v[0] for _,v in bins))
        # In a balanced bin excess Brier loss is the squared distance to 1/2.
        require(loss/count == Fraction(1,4) + sum((p-Fraction(1,2))**2 * (v[1]+v[0]) for p,v in bins)/count)
        metrics[model] = dict(brier=str(loss/count), calibration=str(deviation/count),
                              frequencies=[dict(p=str(p), tasks=v[1]+v[0], saved=v[1])
                                           for p, v in sorted(bins)])
    return dict(results=results, checked=predictions, metrics=metrics)


if __name__ == '__main__':
    data = verify()
    if sys.argv[1:] == ['--verify']:
        require(data == json.loads((HERE/'transfer_rates.json').read_bytes()))
        print('independent recalculation passed')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
