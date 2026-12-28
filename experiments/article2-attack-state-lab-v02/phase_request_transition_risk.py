"""Passive diagnostic for the remaining lifetime of a task on the current line.

This estimates a conditional frequency, not a guarantee of purpose. Only a
confirmed preceding chain can invoke it. No clock or run identity is a label.
"""
from bisect import bisect_right
from typing import NamedTuple

from phase_request_read_continuity import ReadContinuity, SURVEY, DISPUTED


class Lifetimes:
    """Age from confirmed reopening to the next independently timed transition."""
    def __init__(self, ages):
        self.ages = tuple(sorted(ages))
        if not self.ages or any(type(t) is not int or t <= 0 for t in self.ages):
            raise ValueError('incomplete duration table')

    def at_risk(self, previous, current):
        if not (type(previous) is type(current) is int and 0 <= previous < current):
            raise ValueError('invalid prefix age')
        prior = bisect_right(self.ages, previous)
        return len(self.ages)-prior, bisect_right(self.ages, current)-prior


class Estimate(NamedTuple):
    baseline: int
    sliding: int
    risk: int
    empirical: int
    margin: int
    shorter: int
    longer: int


def safe(tables, before, now, *, extra=1, margin=0, scale=10):
    if (len(tables)!=2 or not all(type(t) is Lifetimes for t in tables)
            or type(extra) is not int or extra not in (0,1)
            or type(scale) is not int or scale not in (9,10,11)
            or type(margin) is not int or margin<0
            or type(before) is not int or type(now) is not int or not 0<=before<now):
        raise ValueError('invalid observation')
    # Round outwards, never shorten a scaled observation interval.
    x = max(0,before*scale//10-margin)
    y = (now*scale+9)//10+margin
    for table in tables:
        n,k = table.at_risk(x,y)
        if not n or 20*(k+extra)>n+extra:
            return False
    return True


def refine(candidate, tables, previous=None, current=None):
    original = candidate.baseline
    if not candidate.support:
        return Estimate(*([original]*len(Estimate._fields)))
    if original != DISPUTED or candidate.sliding != SURVEY:
        raise ValueError('unexpected nomination')
    def limit(**kw):
        return SURVEY if safe(tables,previous,current,**kw) else original
    return Estimate(original,candidate.sliding,limit(),limit(extra=0),
                    limit(margin=16_000_000),limit(scale=9),limit(scale=11))


class TransitionRisk(ReadContinuity):
    def __init__(self, model, rules, *, tables):
        super().__init__(model,rules)
        self.tables = tables

    def chain(self, at, q, receipts=(), *, notes=(), notice=None, change=None, proof=None):
        answer = super().chain(at,q,receipts,notes=notes,notice=notice,
                               change=change,proof=proof)
        if not answer.support:
            return refine(answer,self.tables)
        lane = self.tracker.live[q.before][0]
        c = self._chains[lane]
        return refine(answer,self.tables,c.last-c.opened,at-c.opened)
