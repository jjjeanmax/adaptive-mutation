"""Paired, scenario-stratified family resampling; no window-level resampling."""
from __future__ import annotations
import numpy as np


def from_confusion(matrix):
    c = np.asarray(matrix, dtype=float)
    if c.shape != (6, 7) or not np.isfinite(c).all() or np.any(c < 0):
        raise ValueError('Expected a nonnegative finite 6 by 7 confusion matrix.')
    tp = np.diag(c[:, :6]); support = c.sum(axis=1)
    fp = c[:, :6].sum(axis=0) - tp; fn = support - tp
    divide = lambda a, b: np.divide(a, b, out=np.zeros_like(a), where=b > 0)
    f1 = divide(2*tp, 2*tp+fp+fn)
    n = c.sum()
    return {'windows': int(n), 'accuracy': float(tp.sum()/n) if n else None,
            'macro_f1': float(f1.mean()),
            'unknown_fraction': float(c[:, 6].sum()/n) if n else None,
            'per_class': [{'state': j, 'support': int(support[j]), 'tp': int(tp[j]),
                           'fp': int(fp[j]), 'fn': int(fn[j]),
                           'precision': float(divide(tp, tp+fp)[j]),
                           'recall': float(divide(tp, support)[j]), 'f1': float(f1[j])}
                          for j in range(6)], 'confusion': c.astype(int).tolist()}


def paired_interval(records, target, control, replicates=2000, seed=40771):
    if replicates < 100:
        raise ValueError('At least 100 bootstrap repetitions are required.')
    strata = {}
    for r in records:
        strata.setdefault(r['scenario'], {}).setdefault(r['family'], []).append(r)
    if set(strata) != set(range(6)):
        raise ValueError('All six scenario strata must be represented.')
    arrays = []
    counts = {}
    for scenario, families in sorted(strata.items()):
        pairs = []
        for members in families.values():
            if len(members) != 2 or {r['mode'] for r in members} != {'static', 'mutated'}:
                raise ValueError('Each family must contain exactly one static/mutated pair.')
            pairs.append([sum((np.array(r['methods'][m]['confusion']) for r in members),
                              np.zeros((6, 7))) for m in (target, control)])
        arrays.append(np.array(pairs)); counts[str(scenario)] = len(pairs)
    total = sum((a.sum(axis=0) for a in arrays), np.zeros((2, 6, 7)))
    delta = from_confusion(total[0])['macro_f1'] - from_confusion(total[1])['macro_f1']
    if min(counts.values()) < 2:
        return {'difference': delta, 'low': None, 'high': None, 'families': counts,
                'reason': 'Fewer than two families per scenario; no interval estimated.'}
    rng = np.random.default_rng(seed)
    values = []
    for _ in range(replicates):
        selected = sum((a[rng.integers(len(a), size=len(a))].sum(axis=0) for a in arrays),
                       np.zeros((2, 6, 7)))
        values.append(from_confusion(selected[0])['macro_f1'] -
                      from_confusion(selected[1])['macro_f1'])
    low, high = np.quantile(values, [.025, .975])
    return {'difference': delta, 'low': float(low), 'high': float(high),
            'half_width': float((high-low)/2), 'families': counts,
            'replicates': replicates, 'seed': seed,
            'method': 'paired_family_percentile_bootstrap_stratified_by_scenario',
            'scope': 'Conditional on the frozen models and this generator; not universal validity.'}
