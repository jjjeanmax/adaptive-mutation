"""Bounded type substitution on completed observations of a single line.

The caller supplies at most six completed pairs and only the kind of the
current request. No labels, role, clock, selection rule or response of that
request are visible at inference. The table is built only on the train fold.
"""
from functools import lru_cache
from types import MappingProxyType

from phase_request_graph402 import ALL, _check_op, _check_code
from phase_marginal447 import maximum
from phase_explicit_gap447 import METHODS as LEGACY

BASE = LEGACY.index("returns")
NAMES = ("returns", "exact", "prior_gap", "either", "guard")
WIDTH = 6


def validate(h, op):
    _check_op(op)
    if type(h) is not tuple or len(h) > WIDTH:
        raise ValueError("invalid prefix")
    for x in h:
        if type(x) is not tuple or len(x) != 2 or x[1] is None:
            raise ValueError("missing observation")
        _check_op(x[0])
        _check_code(x[1])


def views(h, op):
    # Mask one type. Preserve position and the past code, even when
    # looking up an alternative type at the same position.
    yield (h,op)
    for i,(_,code) in enumerate(h):
        yield (h[:i]+((None,code),)+h[i+1:],op)
    yield (h,None)


class Neighbourhood:
    def __init__(self, examples, legacy):
        counts = {}
        for history,op,q in examples:
            validate(history,op)
            if type(q) is not int or q not in range(6):
                raise ValueError("invalid phase")
            for key in views(history,op):
                counts.setdefault(key,[0]*6)[q] += 1
        self.table = MappingProxyType({k:tuple(v) for k,v in counts.items()})

        @lru_cache(maxsize=16384)
        def predict(h,op):
            tail = h[-3:]
            original = legacy.issue(tail,tail,op)[BASE]
            exact = self.table.get((h,op))
            if exact:
                winner = maximum(exact)
                return original,winner,winner,winner,winner
            # Only on an exact miss. Every matching training example then
            # contributes exactly once even when the same kind repeats.
            keys = tuple(views(h,op))
            past = [0]*6
            for key in keys[1:-1]:
                v = self.table.get(key)
                if v:
                    for q,n in enumerate(v):
                        past[q] += n
            former = maximum(past)
            last = self.table.get(keys[-1],(0,)*6)
            total = maximum(tuple(x+y for x,y in zip(past,last,strict=True)))
            guarded = (former | maximum(last)) or ALL
            return original,original,former or original,total or original,guarded
        self._predict = predict

    def issue(self, h, op):
        validate(h,op)
        return self._predict(h,op)
