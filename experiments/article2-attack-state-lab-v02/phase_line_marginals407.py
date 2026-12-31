"""Passive two-line inference with marginal assignment probabilities.

As in 406, every issue and return must arrive in order, and only the
completion codes may be missing. Reset on any stream error. Scores are
diagnostic and cannot authorize actions or attest a task's purpose.
"""
from collections import Counter
from math import exp, log, log1p
from types import MappingProxyType

from phase_joint_paths406 import Joint, _replace, m


class Counts:
    def __init__(self):
        self.labels = Counter()
        self.transitions = Counter()

    def add(self, op, phase, previous=None, *, adjacent=True):
        if (type(op) is not str or op not in m.OPS or type(phase) is not int
                or not 0 <= phase < 6 or type(adjacent) is not bool
                or previous is not None and (type(previous) is not str or previous not in m.OPS)):
            raise ValueError('bad training item')
        self.labels[op, phase] += 1
        if adjacent:
            self.transitions[previous, op] += 1


class Rules:
    def __init__(self, left, right):
        labels = left.labels + right.labels
        full = {}
        mode = {}
        for op in m.OPS:
            high = max(labels[op, q] for q in range(6))
            full[op] = sum(1 << q for q in range(6) if labels[op, q]) or 63
            mode[op] = sum(1 << q for q in range(6) if labels[op, q] == high)
        self.controls = MappingProxyType({o: ((full[o],)*2, (mode[o],)*2) for o in m.OPS})
        a, b = left.transitions, right.transitions
        scores = {}
        for prev in (None, *m.OPS):
            for op in m.OPS:
                scores[prev, op] = tuple(
                    log((table[prev, op]+1) /
                        (sum(table[prev, x] for x in m.OPS)+len(m.OPS)))
                    for table in (a+b, a, b))
        self.scores = MappingProxyType(scores)


def _plus(left, right):
    if left is None:
        return right
    return tuple(max(x, y)+log1p(exp(-abs(x-y))) for x, y in zip(left, right, strict=True))


def _normalize(values):
    if not values:
        raise ValueError('no plausible allocation')
    # A common offset per training table cancels. Store logs, even for
    # very unlikely paths that may later become the only possible ones.
    hi = tuple(map(max, zip(*values.values())))
    return {key: tuple(x-y for x, y in zip(value, hi)) for key, value in values.items()}


def _probabilities(zero, one):
    if zero is None or one is None:
        return (float(one is None),)*3
    return tuple((1/(1+exp(y-x)) if x >= y else exp(x-y)/(1+exp(x-y)))
                 for x, y in zip(zero, one, strict=True))


def _select(pair, lane):
    return pair if lane is None else _replace(pair, 1-lane, 0)


def decisions(rank, joint, probabilities):
    """The relative costs and the three marginal estimates use no current code."""
    p, a, b = probabilities
    odds = _select(rank, 0 if p >= .95 else 1 if p <= .05 else None)
    if not joint[1]:
        pick = rank if min(a, b) < .5 else joint
    elif not joint[0]:
        pick = rank if max(a, b) > .5 else joint
    else:
        pick = _select(rank, 0 if min(a, b) >= .95 else 1 if max(a, b) <= .05 else None)
    return odds, pick


class Marginal(Joint):
    """Retain the minimum cost AND the total weight for each joint state."""

    def __init__(self, kernel, rules, limit=16384):
        super().__init__(kernel, limit)
        self.rules = rules
        self.mass = {next(iter(self.paths)): (0., 0., 0.)}
        self.weights = None

    def issue_at(self, t, method, op):
        _, paths, rank, _, _, joint = super().issue_at(t, method, op)
        col, items = self.proposals
        step_best, step_pair = 2, [0, 0]
        weights, totals = [], [None, None]
        for pair, busy, lane, _ in items:
            states = pair[lane]
            _, mask, step = self.kernel.predict(states, col)
            if step < step_best:
                step_best, step_pair = step, [0, 0]
            if step == step_best:
                step_pair[lane] |= mask
            # One possible operation history per line within this allocation.
            # Hidden codes have no influence on the identity of the last op.
            previous = next(iter(states))[2]
            prev = previous[0] if previous else None
            delta = self.rules.scores[prev, op]
            normalization = log(busy.count(None))
            values = tuple(x+y-normalization for x, y in zip(self.mass[pair, busy], delta))
            weights.append(values)
            totals[lane] = _plus(totals[lane], values)
        self.weights = weights
        p = _probabilities(*totals)
        odds, pick = decisions(rank, joint, p)
        return (paths, tuple(step_pair), joint, odds, pick), p

    def observe(self, status):
        pending = self.proposals
        super().observe(status)
        col, proposals = pending
        result = {}
        for (pair, busy, lane, _), v in zip(proposals, self.weights, strict=True):
            key = pair, _replace(busy, lane, (col, status))
            result[key] = _plus(result.get(key), v)
        self._commit_mass(result)
        self.weights = None

    def returned(self, t, lane, status):
        super().returned(t, lane, status)
        result = {}
        for (pair, busy), v in self.mass.items():
            if busy[lane] is None:
                continue
            col, server = busy[lane]
            if status is not None and server is not None and status != server:
                continue
            code = server if server is not None else status
            states = self.kernel.advance(pair[lane], col, code)
            key = _replace(pair, lane, states), _replace(busy, lane, None)
            result[key] = _plus(result.get(key), v)
        self._commit_mass(result)

    def _commit_mass(self, result):
        if result.keys() != self.paths.keys():
            raise ValueError('inconsistent support')
        self.mass = _normalize(result)
