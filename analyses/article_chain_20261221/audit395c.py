"""Post-hoc sensitivity and cross-check for the bank data. Aggregate outputs only."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture395b as original
import numpy as np
from scipy import sparse
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix

EXTRA = {'width': [4], 'first_possible': [5], 'contrast': [6, 7], 'bounds': [4, 5]}
LIMITS = (1, 10, 50)
EDGES = [0, .001, .01, .05, .2, .5, .95, 1]
BASE = ('context', 'destination', 'range')
SELECT = {**{k: list(range(n)) for k, n in zip(BASE, (3, 4, 8))},
          **{k: [0, 1, 2, 3] + v for k, v in EXTRA.items()}}


def cut_at(scores, per_thousand):
    scores = np.asarray(scores)
    if not len(scores) or not np.isfinite(scores).all() or not (0 <= per_thousand <= 1000):
        raise ValueError('invalid budget or scores')
    # From the top, accept only complete groups within the budget.
    levels, counts = np.unique(scores, return_counts=True)
    take = np.cumsum(counts[::-1]) * 1000 <= len(scores) * per_thousand
    return float(levels[::-1][take][-1]) if take.any() else 2.


def sensitivity(data, j, run):
    raw, folds, _, history, current, x = data
    valid = np.flatnonzero(folds == (j + 1) % 5)
    test = np.flatnonzero(folds == j)
    train = np.flatnonzero((folds != j) & (folds != (j + 1) % 5))
    obs = original.verdicts(raw, folds != j)
    original.check(np.all(obs[test] == -1) and np.array_equal(test, run[0]))
    h = sparse.hstack((original.vector(history, train, (1, 3)),
                       original.vector(current, train, (1, 1))), format='csr')
    ret = {}
    for name, idx in SELECT.items():
        design = sparse.hstack((h, x[:, idx]), format='csr')
        model = original.LogisticRegression(C=1., solver='lbfgs', max_iter=1000, tol=1e-8)
        model.fit(design[train], obs[train])
        p = model.predict_proba(design)[:, 1]
        cut = original.threshold(obs[valid], p[valid])
        if name in BASE:
            original.check(np.array_equal(p[test], run[1][name]) and cut == run[3][name])
        budgets = {}
        for rate in LIMITS:
            b = cut_at(p[valid], rate)
            original.check((p[valid] >= b).sum() * 1000 <= len(valid) * rate)
            budgets[str(rate)] = (p[test] >= b)
        ret[name] = (p[test], p[test] >= cut, budgets)
    return ret


def counts(y, flag):
    return [int(np.sum(flag & (y == i))) for i in (1, 0)]


def reliability(y, p):
    ix = np.searchsorted(EDGES[1:-1], p, side='right')
    return [[int(np.sum(ix == k)), float(p[ix == k].sum()), int(y[ix == k].sum())]
            for k in range(len(EDGES)-1)]


def transitions(y, a, b):
    return {name: counts(y, flag) for name, flag in
            [('kept', a & b), ('lost', a & ~b), ('added', ~a & b), ('neither', ~a & ~b)]}


def audit():
    data = original.read()
    runs = [original.fit_all(i, data) for i in range(5)]
    original.confirm('cross395b.json', [original.signature(r) for r in runs])
    rows = [sensitivity(data, j, r) for j, r in enumerate(runs)]
    base = original.assess(data, runs)
    original.confirm('results395b.json', base)
    order = np.concatenate([r[0] for r in runs])
    original.check(np.array_equal(np.sort(order), np.arange(original.N)))
    y = original.verdicts(data[0], np.ones(original.N, dtype=bool))[order]
    for k in original.NAMES:
        p = np.concatenate([r[1][k] for r in runs])
        a = np.concatenate([r[2][k] for r in runs])
        m = base['all'][k]
        original.check(abs(average_precision_score(y, p) - m['ap']) < 1e-12)
        original.check(abs(brier_score_loss(y, p) - m['brier']) < 1e-12)
        original.check(confusion_matrix(y, a, labels=[0, 1])[:, 1].tolist() == [m['fp'], m['tp']])
    reports, flags = {}, {}
    for k in SELECT:
        p = np.concatenate([r[k][0] for r in rows])
        flags[k] = np.concatenate([r[k][1] for r in rows])
        budgets = {str(b): counts(y, np.concatenate([r[k][2][str(b)] for r in rows]))
                   for b in LIMITS}
        reports[k] = dict(ap=float(average_precision_score(y, p)),
                          brier=float(brier_score_loss(y, p)), original=counts(y, flags[k]),
                          budgets=budgets, reliability=reliability(y, p))
    changes = {a+'__'+b: transitions(y, flags[a], flags[b])
               for a, b in zip(BASE, BASE[1:])}
    return dict(order=['confirmed', 'other'], changes=changes, bins=EDGES,
                reliability_columns=['n', 'expected', 'confirmed'], models=reports)


if __name__ == '__main__':
    original.output('adjudication395c.json', audit())
    print('All seven baseline forecasts verified. Sensitivity complete.')
