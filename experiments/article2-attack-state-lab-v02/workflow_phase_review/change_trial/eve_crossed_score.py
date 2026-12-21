"""Reproduce all decisions and score the probabilities recorded before continuing."""
import argparse
from collections import Counter
from fractions import Fraction
from pathlib import Path

from . import eve_crossed as x
from .run import require, encode


def reliability(items):
    levels = Counter(p for p, _ in items)
    hits = Counter(p for p, outcome in items if outcome)
    if not items:
        return dict(n=0, brier=None, calibration=None, levels=[])
    n = len(items)
    brier = sum((p - y)**2 for p, y in items)/n
    calibration = sum(abs(p*count - hits[p]) for p, count in levels.items())/n
    return dict(n=n, brier=str(brier), calibration=str(calibration),
                levels=[dict(p=str(p), count=levels[p], stored=hits[p]) for p in sorted(levels)])


def score(folder):
    design = x.Forecast()
    report = x.archive.score(folder, design=design)
    rows = x.archive.s.read(folder/'frozen.jsonl')
    truth = {r['operation']: r['stored'] for r in x.archive.s.read(folder/'final.jsonl')}
    forecasts = {}
    controls = [r for r in rows if r['policy'] == 'control']
    for method in ('base', 'declaration', 'prefix', 'joint'):
        bins = dict(all=[], unseen=[], stable=[], switched=[])
        for r in controls:
            forecast = r['decision']['forecast'][method]
            outcome = truth[r['request']['operation']]
            entry = Fraction(forecast['p']), int(outcome)
            bins['all'].append(entry)
            if forecast['n'] == 0:
                bins['unseen'].append(entry)
            bins['switched' if r['condition'].startswith('switch') else 'stable'].append(entry)
        forecasts[method] = {k: reliability(items) for k, items in bins.items()}
    for name in ('declared', 'own', 'own_and_neighbor'):
        cells = report['exploratory_limits'][name]['values']
        report['exploratory_limits'][name]['balanced_cells'] = sum(c['saved'] == c['counted'] for c in cells)
    return dict(report, training_sha256=x.PIN, forecasts=forecasts)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = score(args.folder)
    output = args.folder / 'summary.json'
    if args.verify:
        require(encode(result) == output.read_bytes(), 'archived summary mismatch')
    else:
        with output.open('xb') as f:
            f.write(encode(result))
    print(result['tasks'], result['delivered_parts'], result['stored_files'], result['late'])
