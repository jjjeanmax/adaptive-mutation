"""Passive diagnostic of duration given a q3 start, never evidence of that start.

A completed duration T is observed exactly. Right censoring at c only says
T >= c because the archive stops before c. No assumption about independence
of censoring is needed for the finite-sample identification interval.
"""
from bisect import bisect_right
from typing import NamedTuple
from phase_request_transition_risk import Lifetimes, TransitionRisk, SURVEY, DISPUTED


class Bounds(NamedTuple):
    completed: int
    total: int
    lower: int
    upper: int


class Censored(Lifetimes):
    def __init__(self, ages, censored):
        super().__init__(ages)
        self.censored = tuple(sorted(censored))
        if any(type(t) is not int or t <= 0 for t in self.censored):
            raise ValueError('invalid censoring time')

    def at(self, age):
        if type(age) is not int or age < 0:
            raise ValueError('invalid age')
        known = bisect_right(self.ages, age)
        possible = bisect_right(self.censored, age)
        n = len(self.ages)
        return Bounds(n, n+len(self.censored), known, known+possible)


class Estimate(NamedTuple):
    baseline: int
    sliding: int
    conditional: int
    complete_only: int
    optimistic: int
    conservative: int
    retained: int


def small(count, n):
    # Same add-one selection convention as 271A, not a confidence bound.
    return 20*(count+1) <= n+1


def diagnostic(previous, tables, age):
    if previous.baseline == previous.sliding:
        return Estimate(*([previous.baseline]*len(Estimate._fields)))
    if (previous.baseline != DISPUTED or previous.sliding != SURVEY
            or len(tables) != 2 or not all(type(t) is Censored for t in tables)):
        raise ValueError('need two cohorts and an eligible chain')
    rows = [t.at(age) for t in tables]
    def pick(cond):
        return SURVEY if all(cond(r) for r in rows) else previous.baseline
    return Estimate(previous.baseline, previous.sliding, previous.risk,
                    pick(lambda r: small(r.lower, r.completed)),
                    pick(lambda r: small(r.lower, r.total)),
                    pick(lambda r: small(r.upper, r.total)),
                    previous.baseline)


class CensoredRisk(TransitionRisk):
    def __init__(self, model, rules, *, cohorts):
        self.cohorts = cohorts
        super().__init__(model, rules, tables=tuple(Lifetimes(t.ages) for t in cohorts))

    def chain(self, at, q, receipts=(), *, notes=(), notice=None, change=None, proof=None):
        older = super().chain(at, q, receipts, notes=notes, notice=notice,
                              change=change, proof=proof)
        age = None
        if older.sliding != older.baseline:
            lane = self.tracker.live[q.before][0]
            age = at-self._chains[lane].opened
        # The task does not have an independently attested starting phase.
        # All alternative singleton estimates are conditional diagnostics.
        return diagnostic(older, self.cohorts, age)
