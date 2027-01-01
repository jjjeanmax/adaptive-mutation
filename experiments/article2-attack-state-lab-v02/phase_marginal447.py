"""Passive two-client phase estimates by summing latent assignment weights.

One process, complete ordered headers and one completion per request. A
trusted local dispatcher may use a lane to select a mask at delivery. The
line assignment is not fed back into the set of preceding histories.
"""
from functools import lru_cache
from types import MappingProxyType

from phase_request_graph402 import _check_op, _check_code
from phase_transition446 import Causal, POLICIES as PRIOR

POLICIES = ("backoff", "late", "rare_change", "direct", "blind", "previous", "loss")
NONE = (0,)*6


def maximum(weights):
    n = max(weights)
    return sum(1 << q for q, x in enumerate(weights) if x == n) if n else 0


class Counts:
    def __init__(self, examples):
        groups = {}
        for history, code, op, q in examples:
            if type(history) is not tuple or len(history) > 3 or type(q) is not int or q not in range(6):
                raise ValueError("invalid training row")
            _check_op(op)
            _check_code(code)
            for x in history:
                if x is not None:
                    _check_op(x)
            if None in history:
                continue
            if bool(history) != (code is not None):
                raise ValueError("completion does not match history")
            for z in (None, code) if code is not None else (None,):
                row = groups.setdefault((history,z),{})
                for k in (None, op):
                    row.setdefault(k,[0]*6)[q] += 1
        self.table = MappingProxyType({
            k:MappingProxyType({op:tuple(v) for op,v in group.items()})
            for k,group in groups.items()})

    def scores(self, u, v, a, b, x, y):
        """Conditional scores for the given line, using past completions."""
        row = self.table.get((u,x))
        other = self.table.get((v,y))
        if not row or not other:
            row = self.table.get((u,None))
            other = self.table.get((v,None))
        if not row or not other:
            return 0,0
        direct = row.get(a,NONE)
        n = sum(other.get(b,NONE))
        m = sum(other.get(a,NONE))
        weights = [n*r + m*s for r,s in zip(direct,row.get(b,NONE),strict=True)]
        return maximum(direct), maximum(weights)

    def estimate(self, histories, a, b, codes, default, baseline):
        _check_op(a)
        if b is not None:
            _check_op(b)
        if not histories or len(codes) != 2 or not (default[0] and default[1]):
            raise ValueError("need a free two-line prefix")
        for code in codes:
            _check_code(code)
        direct = [0,0]
        mixture = [0,0]
        for pair in histories:
            for j in (0,1):
                u, v = pair[j], pair[1-j]
                d, m = self.scores(u,v,a,b,codes[j],codes[1-j])
                direct[j] |= d or baseline[j]
                mixture[j] |= m or default[j]
        return tuple(direct), tuple(mixture)


class Estimates(Causal):
    def __init__(self, params, cache, estimate):
        super().__init__(params, cache)
        self.estimate = estimate
        self.codes = [None,None]
        self.loss = [None,None]
        self.returns = 0

    def issue(self, op):
        previous = self.previous
        ref = super().issue(op)
        base, late, guard = (ref[PRIOR.index(k)] for k in POLICIES[:3])
        if not self.busy:
            states, partner = self.previous[0], None
        elif previous is not None:
            states, partner = previous
        else:
            return (base,)*len(POLICIES)
        histories = self.cache.prepare(states).histories
        def lookup(codes):
            return self.estimate(histories,op,partner,codes,guard,base)
        direct, full = lookup(tuple(self.codes))
        return (base,late,guard,direct,lookup((None,None))[1],full,lookup(tuple(self.loss))[1])

    def returned(self, line, code=None):
        _check_code(code)
        super().returned(line)
        self.codes[line] = code
        self.loss[line] = None if self.returns % 32 < 4 else code
        self.returns += 1


def cached(counts):
    return lru_cache(32768)(counts.estimate)
