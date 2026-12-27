"""What is missing for the four six-phase replays, by run and phase."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PHASES = tuple('q'+str(i) for i in range(6))


def deficit(runs, field):
    # A surplus in a particular run or phase cannot pay down another gap.
    return [sum(max(0,(4*d[g]['n']+4)//5 - d[g][field]) for d in runs)
            for g in PHASES]


def check(value):
    if not value:
        raise ValueError('inconsistent six-phase run totals')


def replay(source, bounds):
    check(bounds['records'] == source['records'])
    out = {}
    for key, totals in source['timing'].items():
        if not key.endswith('/prepared'):
            continue
        tag = key.removesuffix('/prepared')
        rows = [source['runs'][f'{i}/{tag}']['prepared'] for i in range(12)]
        check(sum(d['all']['n'] for d in rows) == 6088)
        full = [d for d in rows if all(g in d and d[g]['n'] for g in PHASES)]
        check(len(full) == 4 == totals['full']['n'])
        cells = [d[g] for d in full for g in PHASES]
        n = sum(c['n'] for c in cells)
        check(n == 2311 == sum(d['all']['n'] for d in full))
        over = sum(20*max(c['excluded'],c['used_excluded']) > c['n'] for c in cells)
        check(over == 0)
        row = dict(n=n, min_by_cell_sum=sum((4*c['n']+4)//5 for c in cells),
                   over_exclusion_budget=over, phase_order=PHASES)
        for k in ('strict','confirmed'):
            missing = deficit(full, k)
            passed = sum(not any(deficit([d],k)) for d in full)
            check(passed == totals['full'][k])
            correct = sum(c[k] for c in cells)
            check(correct == sum(d['all'][k] for d in full))
            row[k] = dict(correct=correct, missing=sum(missing),
                          missing_by_phase=missing, passed_runs=passed)
        if tag.endswith('/4096'):
            old = bounds['summary'][tag+'/strict/measured']
            check(sum(old['missing_by_full_run']) == row['strict']['missing'])
        out[tag] = row
    check(len(out)==8)
    return out


if __name__ == '__main__':
    data = [json.loads((HERE/file).read_bytes())
            for file in ('score250b.json','bounds250b.json')]
    print(json.dumps(replay(*data), sort_keys=True, indent=2))
