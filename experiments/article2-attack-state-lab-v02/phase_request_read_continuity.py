"""Passive diagnostic. A recovered read sequence cannot establish intent.

The parent checks task identity, continuity, revocation and prior outcomes.
Do not use the narrower candidates to actuate a controller.
"""
from typing import NamedTuple

from phase_request_opening_series import OpeningSeries
from phase_request_routine_chain import compatible
from phase_request_two_lines import GAP

SURVEY = 1 << 3
DISPUTED = 1 | SURVEY | (1 << 4)


class Prediction(NamedTuple):
    baseline: int
    bounded: int
    sliding: int
    forced_control: int
    support: int


def candidate(mask, chain, at, call):
    """Only score the pre-response prefix of a previously validated line."""
    if mask != DISPUTED:
        return Prediction(mask, mask, mask, mask, 0)
    if not (compatible(chain, call, at) and chain.scoped and chain.reads):
        return Prediction(mask, mask, mask, SURVEY, 0)
    bounded = at - chain.opened <= GAP
    return Prediction(mask, SURVEY if bounded else mask, SURVEY, SURVEY,
                      3 if bounded else 1)


class ReadContinuity(OpeningSeries):
    def chain(self, at, q, receipts=(), *, notes=(), notice=None, change=None, proof=None):
        mask = super().chain(at, q, receipts, notes=notes, notice=notice,
                             change=change, proof=proof).possible
        entry = None if self.broken else self.tracker.live.get(q.before)
        # RoutineChain also invalidates a line on an overlapping batch.
        c = self._chains[entry[0]] if entry is not None and entry[3] else None
        return candidate(mask, c, at, q)
