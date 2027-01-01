"""An estimator per trusted serial client, with no visibility into other clients."""
from phase_lane_target448 import vector, masks, OPS, DEPTH


def feature(history, op):
    if op not in tuple(OPS) or len(history) > DEPTH:
        raise ValueError("invalid operation or history")
    return vector(tuple((1 << OPS.index(k),code,flag) for k,code,flag in history),
                  op,frozenset())


def combine(short, paired, augmented):
    """Refine the short-history set only on corroborated, consistent evidence."""
    if any(type(x) is not int or not 1 <= x <= 63 for x in (short,paired,augmented)):
        raise ValueError("expected non-empty phase sets")
    if paired == augmented and augmented.bit_count() == 1 and short & augmented:
        return augmented
    return short | augmented


class Direct:
    """Single-row evaluation of a fitted six-class forest, without look-ahead."""
    def __init__(self, model):
        if tuple(model.classes_) != tuple(range(6)) or not len(model.estimators_):
            raise ValueError("six phases required")
        self.trees = []
        for est in model.estimators_:
            t = est.tree_
            leaves = {}
            for j in range(t.node_count):
                if t.children_left[j] < 0:
                    row = t.value[j][0]
                    leaves[j] = tuple(float(x) for x in row/sum(row))
            self.trees.append((t.children_left.tolist(), t.children_right.tolist(),
                               t.feature.tolist(), t.threshold.tolist(), leaves))

    def answer(self, x):
        out = [0.0]*6
        for left,right,f,t,leaves in self.trees:
            j = 0
            while left[j] >= 0:
                j = left[j] if x[f[j]] <= t[j] else right[j]
            for k, p in enumerate(leaves[j]):
                out[k] += p
        return masks([v/len(self.trees) for v in out])[0]


class Client:
    """A pending call never supplies a status or a flag to its own prediction."""
    def __init__(self):
        self.history = ()
        self.pending = None

    def begin(self, op):
        if self.pending is not None:
            raise ValueError("client is busy")
        key = feature(self.history, op)
        self.pending = op
        return key

    def complete(self, code, retired):
        if self.pending is None or type(retired) is not bool:
            raise ValueError("invalid completion")
        if code is not None and (type(code) is not int or not 100 <= code <= 599):
            raise ValueError("invalid status")
        self.history = (*self.history, (self.pending, code, retired))[-DEPTH:]
        self.pending = None
