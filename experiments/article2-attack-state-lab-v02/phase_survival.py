"""Passive evidence for a phase persisting across a bounded observation interval."""
from collections import deque
from math import exp, isfinite

from phase_density import DensityStream
from phase_gaps import ALL

LAG = 3
WIDTH = 747
CHANGED = 6


class PairStream:
    """One history per scope. The model never observes truth or the absolute cut."""
    def __init__(self, words, base, vocabulary):
        self.core = DensityStream(words, base, vocabulary)
        self.past = {}

    def close(self, scope):
        self.core.close(scope)
        self.past.pop(scope, None)

    def cut(self, scope, t, batch, sources):
        status, _, y, z = self.core.cut(scope, t, batch, sources)
        if status in ('missing_source', 'recovering'):
            self.past.pop(scope, None)
            return status, None, None, None
        if z is not None and len(z) != WIDTH:
            raise ValueError('bad input dimension')
        h = self.past.setdefault(scope, deque(maxlen=LAG))
        joint = None
        if len(h) == LAG and z is not None:
            # Empty initial windows are distinct from an interruption.
            initial = h[0]
            joint = z + [int(initial is not None)] + (
                initial if initial is not None else [-1] * WIDTH)
        h.append(z)
        return ('observed' if y is not None else status), y, z, joint


class Survival:
    """Seventh posterior component is a change, never a seventh attack state."""
    def __init__(self, model):
        self.bias = model['base']
        self.trees = model['trees']
        self.temp = model['temperature']
        self.threshold = model['threshold']
        self.columns = model['columns']
        if not (len(self.bias) == 7 and all(map(isfinite, self.bias)) and
                len(self.trees) == 7 * 80 and .05 <= self.temp <= 20 and
                .5 <= self.threshold < 1 and self.columns == 2 * WIDTH + 1):
            raise ValueError('bad model')
        for tree in self.trees:
            if not tree:
                raise ValueError('empty tree')
            for i, (k, split, left, right, value) in enumerate(tree):
                if not (isfinite(value) and isfinite(split) and type(k) is int and
                        type(left) is int and type(right) is int and
                        ((k == -1 and left == right == 0) or
                         (0 <= k < self.columns and i < left < len(tree) and i < right < len(tree)))):
                    raise ValueError('invalid tree')

    def score(self, row):
        if row is None:
            return ALL, ()
        if len(row) != self.columns or not all(map(isfinite, row)):
            raise ValueError('invalid row')
        z = self.bias.copy()
        for j, tree in enumerate(self.trees):
            node = tree[0]
            while node[0] >= 0:
                node = tree[node[2] if row[node[0]] <= node[1] else node[3]]
            z[j % 7] += node[4]
        peak = max(z)
        scores = [exp((v - peak) / self.temp) for v in z]
        total = sum(scores)
        p = tuple(v / total for v in scores)
        best = z.index(peak)
        if best == CHANGED or p[best] < self.threshold:
            return ALL, p
        return (best,), p
