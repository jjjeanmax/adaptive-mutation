"""Passive two-lane responses for one event at a time.

The first header has no pairing indicator. There is no revision of a
response when another request later becomes visible. Never authorizes work.
"""
from functools import lru_cache, reduce
from operator import or_

from phase_completion_context445 import Stream as Observer
from phase_pair_evidence446 import Admission, OPS, _check_op

POLICIES = ("backoff", "late", "relative", "strong", "modal", "average", "empirical")


def win(scores):
    high = max(scores)
    if not high:
        return 63
    return sum(1 << i for i,v in enumerate(scores) if v == high)


def summarize(pairs, evidence):
    # Every mask has 1..6 bits, so 60 is a common denominator.
    scores, empirical = [0]*6, [0]*6
    top = max(evidence)
    mode = 0
    for m, n in zip(pairs, evidence, strict=True):
        if not 1 <= m <= 63:
            raise ValueError("invalid mask")
        w = 60 // m.bit_count()
        for i in range(6):
            if m & (1 << i):
                scores[i] += (n+1)*w
                empirical[i] += n*w
        if n == top:
            mode |= m
    return mode, win(scores), win(empirical)


class First(Admission):
    def one(self, op, j):
        b, f = self.b[op][j], self.forecast[j]
        ix = OPS.index(op)
        rows = []
        strong = True
        for h in self.histories:
            u, v = h[j], h[1-j]
            a, z = (tuple(self.model.freq.get((s, k), 0) for k in OPS) for s in (u,v))
            left = (1 + a[ix]) * (8 + sum(z))
            right = (1 + z[ix]) * (8 + sum(a))
            if right <= left:
                return (b,)*7
            strong = strong and right >= 19*left
            rows.append(z)
        masks = tuple(self.paired(op, alt)[1][j] for alt in OPS)
        versions = [summarize(masks, r) for r in rows]
        return (b,b,f,f if strong else b,*(reduce(or_, vs) for vs in zip(*versions)))

    def propose(self, op):
        _check_op(op)
        return tuple(zip(self.one(op,0),self.one(op,1),strict=True))


class Cache:
    def __init__(self, evidence, answer):
        @lru_cache(maxsize=8192)
        def prepare(states):
            return First(evidence, answer, states)

        @lru_cache(maxsize=32768)
        def first(states, op):
            return prepare(states).propose(op)

        self.prepare = prepare
        self.first = first


class Online:
    def __init__(self, params, cache):
        self.cursor = Observer(*params)
        self.cache = cache
        self.busy = 0
        self.previous = None
        self.issued = None

    def issue(self, op):
        _check_op(op)
        if self.issued is not None or self.busy >= 2:
            raise ValueError("invalid admission")
        if not self.busy:
            states = frozenset(self.cursor.cursor.stream.states)
            rows = self.cache.first(states, op)
            self.previous = states, op
            baseline = self.cursor.issue(op)[3]
            if rows[0] != baseline:
                raise RuntimeError("baseline changed")
        else:
            baseline = self.cursor.issue(op)[3]
            if self.previous is None:
                rows = (baseline,)*len(POLICIES)
            else:
                states, prior = self.previous
                second = self.cache.prepare(states).paired(prior, op)[1]
                rows = (baseline,) + (second,)*(len(POLICIES)-1)
            self.previous = None
        self.issued = op
        return rows

    def registered(self, flag):
        if self.issued is None or type(flag) is not bool:
            raise ValueError("missing request or invalid retirement flag")
        self.cursor.observe(flag)
        self.issued = None
        self.busy += 1

    def returned(self, line):
        if self.issued is not None or not self.busy or type(line) is not int or line not in (0,1):
            raise ValueError("unexpected return")
        self.cursor.returned(line)
        self.previous = None
        self.busy -= 1

    def check_end(self):
        if self.issued is not None or self.busy:
            raise ValueError("incomplete stream")
        self.cursor.check_end()
