"""An explicit positive observation is needed to rule out retirement.

The ledger must bind its result to the endpoint, the time of registration
and the exact generation. Missing observations never imply a live endpoint.
"""
from functools import lru_cache

from phase_prefix442d import Prefix
from phase_prepared440 import OPS, Alternatives
from phase_retirement442b import ConsistentRetirement
from phase_reload443b import routine_possible


def amend(mask, history, op, compatible, confirmed_live):
    if (type(mask) is not int or mask not in range(1, 64)
            or (confirmed_live is not None and type(confirmed_live) is not bool)):
        raise ValueError('invalid phase set or confirmation')
    if routine_possible(history, op, compatible) and (compatible or confirmed_live is not True):
        return mask | 1
    return mask


class LedgerPrefix(Prefix):
    """Two lines. The ledger restriction concerns only the last completion."""
    def __init__(self, model):
        if type(model) is not ConsistentRetirement:
            raise ValueError('expected unguarded reference model')

        @lru_cache(maxsize=16384)
        def prepare(history):
            past = tuple((op, None) for (op, _, _), _ in history)
            compatible, live = history[-1][0][1:] if history else (False, None)
            return tuple(amend(model.answer(past, op, compatible), past, op, compatible, live)
                         for op in OPS)
        self.prepare = prepare
        self.stream = Alternatives(self)

    def registered(self, compatible, confirmed_live=None):
        if (self.stream.pending is None or type(compatible) is not bool
                or (confirmed_live is not None and type(confirmed_live) is not bool)):
            raise ValueError('invalid registration')
        self.stream.pending = (self.stream.pending, compatible, confirmed_live)
        self.stream.registered(200, True)
