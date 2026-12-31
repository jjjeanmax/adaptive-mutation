"""Passive context for triage of an incident at the first alert.

No account, organization, time or incident id enters a fitted parameter.
Threat probability is not the phase of a task and cannot authorize action.
"""
from functools import lru_cache
from math import fsum
from phase_case_profile import Alert, ProfileFit, MASS, LABELS, METHODS
from phase_case_specificity420 import strength

FULL = METHODS.index('full')


def without_roles(a):
    return Alert(a.category, a.detector,
                 tuple((k, 'observed') for k in sorted({k for k, _ in a.profile})))


def bucket(x):
    return sum(x >= n for n in (1, 2, 4, 16, 64, 256))


@lru_cache(maxsize=16384)
def signature(counts):
    level = strength(counts)
    if level is None:
        return None
    n, a, d, x = counts
    return ((a > 0, d > 0, x > 0), tuple(map(bucket, counts)), level)


def keys(alert, counts):
    base = alert.keys()[3]
    if counts is None or base is None:
        return ()
    if type(counts) is not tuple or len(counts) != 4 or any(type(x) is not int for x in counts):
        raise ValueError('invalid history counts')
    flag, size, rank = signature(counts)
    return ((base, flag), (base, flag, size), (base, flag, size, rank))


class Fit:
    def __init__(self):
        self.base = ProfileFit()
        self.layers = [{}, {}, {}]

    def add(self, batch, grade):
        # Construct all keys first so malformed inputs cannot partially train.
        rows = [(a, keys(a, c)) for a, c in batch]
        label = LABELS.index(grade)
        self.base.add([a for a, _ in rows], grade)
        weight = 1.0 / len(rows)
        for _, chain in rows:
            for i, key in enumerate(chain):
                self.layers[i].setdefault(key, [0.0]*3)[label] += weight

    def freeze(self):
        return Model(self.base.freeze(), tuple({k: tuple(v) for k, v in layer.items()}
                                               for layer in self.layers))


class Model:
    def __init__(self, base, layers):
        self.base, self.layers = base, layers

    def predict(self, alert, counts):
        p = self.base.predict_alert(alert)[FULL]
        results = [p]
        chain = keys(alert, counts)
        for i, layer in enumerate(self.layers):
            row = layer.get(chain[i]) if chain else None
            if row is not None:
                total = fsum(row) + MASS
                p = tuple((v + MASS*q)/total for v, q in zip(row, p, strict=True))
            results.append(p)
        return tuple(results)
