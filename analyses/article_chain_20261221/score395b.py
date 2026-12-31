"""395Б. Оценка зафиксированных прогнозов, без чтения архива или подбора по тесту."""
from collections import defaultdict
from hashlib import sha256

import numpy as np


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _ratio(num, den):
    return float(num / den) if den else None


def _rank(y, p):
    """Cumulative counts after entire score ties, from highest to lowest."""
    order = np.argsort(-p)
    q = p[order]
    ends = np.flatnonzero(np.r_[q[:-1] != q[1:], True])
    return q[ends], ends + 1, np.cumsum(y[order], dtype=np.int64)[ends]


def threshold(y, prob):
    """Choose on validation only. A score equal to the threshold triggers an alert."""
    y, p = np.asarray(y), np.asarray(prob, dtype=float)
    _check(y.ndim == 1 and p.shape == y.shape and np.isin(y, [0, 1]).all()
           and ((0 <= p) & (p <= 1)).all(), "invalid validation sample")
    if len(np.unique(y)) < 2:
        return 2.0
    cut, calls, tp = _rank(y, p)
    valid = (calls - tp) * 20 <= len(y) - tp[-1]
    return float(cut[np.argmax(tp[valid])]) if valid.any() else 2.0


def _metrics(y, p, f):
    n, pos = len(y), int(y.sum())
    neg = n - pos
    values, calls, hits = _rank(y, p)
    ap = _ratio(np.dot(np.diff(hits, prepend=0), hits / calls), pos)
    # Snap each nominal decile boundary to the nearer end of a tie (left on ties).
    boundaries = np.r_[0, calls]
    target = np.arange(1, 10) * n
    right = np.searchsorted(10 * boundaries, target)
    left = right - 1
    cuts = np.where(target * 2 <= 10 * (boundaries[left] + boundaries[right]), left, right)
    edges = np.unique(np.r_[0, cuts, len(calls)])
    mass = np.r_[0., np.cumsum(values * np.diff(boundaries))]
    actual = np.r_[0, hits]
    ece = float(np.abs(np.diff((mass - actual)[edges])).sum() / n)
    tp = int(f[y == 1].sum())
    fp = int(f[y == 0].sum())
    decision = np.where(p <= .05, 0, np.where(p >= .95, 2, 1))
    cm = np.bincount(y * 3 + decision, minlength=6).reshape(2, 3)
    return dict(n=n, positives=pos, brier=float(np.square(p - y).mean()), ap=ap,
                ece=ece, ece_bins=len(edges) - 1, tp=tp, fp=fp, recall=_ratio(tp, pos),
                precision=_ratio(tp, tp + fp), unconfirmed_rate=_ratio(fp, neg),
                passes_binary=bool(pos and neg and 5 * tp >= 4 * pos and 20 * fp <= neg),
                confident=cm.tolist(),
                passes_confident=bool(pos and neg and 5 * cm[0, 0] >= 4 * neg
                                      and 5 * cm[1, 2] >= 4 * pos
                                      and 20 * cm[0, 2] <= neg and 20 * cm[1, 0] <= pos))


def _groups(y, keys, folds, indices):
    """Use original indices even for one fold. Neither predictions nor rarity affect pairs."""
    def digest(i):
        return sha256(f"395pair{i}".encode("ascii")).digest()

    groups = defaultdict(lambda: ([], []))
    for i in indices:
        key = keys[i]
        if key is not None:
            _check(isinstance(key, tuple) and len(key) == 4 and
                   all(isinstance(k, (int, np.integer)) for k in key), "invalid four-code key")
            groups[folds[i], key][y[i]].append(i)
    for controls, confirmed in groups.values():
        if controls and confirmed:
            yield np.array(sorted(confirmed, key=digest)), np.array(sorted(controls, key=digest))


def _pairs(groups, p, f=None):
    matched = wins = ties = correct = cases = comparisons = 0
    all_wins = all_ties = 0.
    for a, b in groups:
        size = min(len(a), len(b))
        # Missing rarity removes a comparison, never changes its assigned control.
        ok = np.isfinite(p[a[:size]]) & np.isfinite(p[b[:size]])
        x, z = a[:size][ok], b[:size][ok]
        matched += len(x)
        wins += int((p[x] > p[z]).sum())
        ties += int((p[x] == p[z]).sum())
        if f is not None:
            correct += int(((f[x] == 1) & (f[z] == 0)).sum())
        u, v = p[a], p[b]
        u, v = u[np.isfinite(u)], np.sort(v[np.isfinite(v)])
        if len(v):
            cases += len(u)
            comparisons += len(u) * len(v)
            below = np.searchsorted(v, u, side="left")
            through = np.searchsorted(v, u, side="right")
            all_wins += below.sum() / len(v)
            all_ties += (through - below).sum() / len(v)
    return dict(matched=matched, wins=wins, ties=ties, win_rate=_ratio(wins, matched),
                both_correct=correct if f is not None else None, cases=cases,
                comparisons=comparisons, all_win_rate=_ratio(all_wins, cases),
                all_tie_rate=_ratio(all_ties, cases))


def score(labels, keys, folds, predictions, flags, rarity):
    """Pool only scored folds. Paired comparisons always stay inside each fold."""
    y, fold, r = np.asarray(labels), np.asarray(folds), np.asarray(rarity, dtype=float)
    _check(y.ndim == 1 and len(keys) == len(y) and y.shape == fold.shape == r.shape
           and np.isin(y, [-1, 0, 1]).all() and np.isin(fold, np.arange(5)).all(),
           "invalid labels, keys or folds")
    y, fold = y.astype(int), fold.astype(int)
    used = y != -1
    _check(used.any() and not np.intersect1d(fold[used], fold[~used]).size,
           "expected whole evaluated folds")
    _check(predictions and predictions.keys() == flags.keys() and "rarity" not in predictions,
           "invalid model set")
    models = {}
    for name in predictions:
        p = np.asarray(predictions[name], dtype=float)
        f = np.asarray(flags[name])
        _check(y.shape == p.shape == f.shape and np.isin(f[used], [0, 1]).all()
               and ((0 <= p[used]) & (p[used] <= 1)).all()
               and np.isnan(p[~used]).all() and (f[~used] == -1).all(), "invalid scores or flags")
        models[name] = p, f
    groups = list(_groups(y, keys, fold, np.flatnonzero(used)))
    result = {}
    for part in [None, *np.unique(fold[used])]:
        idx = np.flatnonzero(used if part is None else fold == part)
        subset = groups if part is None else [g for g in groups if fold[g[0][0]] == part]
        out = {"rarity": {"pairs": _pairs(subset, r)}}
        for name, (p, f) in models.items():
            out[name] = _metrics(y[idx], p[idx], f[idx])
            out[name]["pairs"] = _pairs(subset, p, f)
        result["all" if part is None else str(part)] = out
    return result
