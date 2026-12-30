"""Passive request-only phase baseline. No statuses or identity features."""
import numpy as np
from sklearn.ensemble import RandomForestClassifier

OPS = tuple("GDCOHJRX")
WINDOWS = (4, 12, 32)
ALL = 63


def features(ops):
    """Output at i uses only ops[:i+1]. Row i predicts the current operation."""
    n = len(ops)
    if any(type(op) is not str or op not in OPS for op in ops):
        raise ValueError("unrecognised operation")
    raw = np.eye(len(OPS), dtype=np.uint8)[[OPS.index(x) for x in ops]]
    # Cumulative history excludes the current operation.
    hist = np.zeros((n + 1, len(OPS)), dtype=np.int64)
    np.cumsum(raw, axis=0, out=hist[1:])
    blocks = [raw]
    for lag in (1, 2, 3, 4):
        prev = np.zeros_like(raw)
        prev[lag:] = raw[:-lag]
        blocks.append(prev)
    for width in WINDOWS:
        freq = hist[:-1].copy()
        freq[width:] -= hist[:max(n - width, 0)]
        blocks.append(freq.astype(np.uint8))
    return np.concatenate(blocks, axis=1)


def fit(cases):
    x = []
    y = []
    for case in cases:
        if not case:
            continue
        x.append(features([op for op, _, _ in case]))
        y.extend(q for _, _, q in case)
    if any(type(q) is not int or not 0 <= q < 6 for q in y) or set(y) != set(range(6)):
        raise ValueError("incomplete or invalid training labels")
    forest = RandomForestClassifier(n_estimators=64, min_samples_leaf=12,
        max_features="sqrt", max_depth=24, random_state=342, n_jobs=1)
    return forest.fit(np.concatenate(x), np.array(y))


def masks(probabilities):
    """Return bit sets for 95% of the mass, including ties. No calibration claim."""
    p = np.asarray(probabilities)
    if p.ndim != 2 or p.shape[1] != 6 or not np.isfinite(p).all() or (p < 0).any():
        raise ValueError("invalid input")
    if not np.allclose(p.sum(axis=1), 1.0, rtol=0, atol=1e-10):
        raise ValueError("not a probability vector")
    order = np.sort(p, axis=1)[:, ::-1]
    stop = np.argmax(order.cumsum(axis=1) >= 0.95 - 1e-12, axis=1)
    limit = order[np.arange(p.shape[0]), stop]
    return np.sum((p >= limit[:, None] - 1e-12) * (1 << np.arange(6)), axis=1).astype(np.uint8)


class Online:
    """One instance per verified line. A new task needs its own instance."""
    def __init__(self, forest):
        self.forest = forest
        self.ops = []

    def issue(self, op):
        x = features(self.ops + [op])[-1:]
        values = self.forest.predict_proba(x)
        mask = int(masks(values)[0])
        self.ops = (self.ops + [op])[-max(WINDOWS):]
        return mask
