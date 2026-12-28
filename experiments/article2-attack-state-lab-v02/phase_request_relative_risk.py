"""Passive experiment with two empirical duration distributions.

Durations from the completed opening series normalize the current age. No
label or current response enters the decision. A short elapsed time is not
evidence of an incident or a justification for any protective operation.
"""
from bisect import bisect_right
from fractions import Fraction
from typing import NamedTuple

from phase_request_handler_history import CATALOG, OPEN
from phase_request_transition_risk import TransitionRisk, SURVEY
from phase_request_two_lines import GAP, DEPTH


class Scale(NamedTuple):
    start: int
    last: int
    key: str
    service: int
    failures: int
    opened: int | None = None
    reads: int = 0


def advance(past,at,call,result,witness,trusted):
    """Update a single, complete and uniquely bound previous tick."""
    if result.joined:
        return None
    if past is not None and not (past.key==call.before and past.service==call.service
                                and 0<at-past.last<=GAP):
        past = None
    changed = result.after!=call.before
    if call.method=='POST' and call.kind==OPEN and trusted is True:
        if witness is False and not changed and result.status==401:
            if past is None or past.opened is not None:
                return Scale(at,at,call.before,call.service,1)
            return past._replace(last=at,failures=min(DEPTH,past.failures+1))
        if (past is not None and past.opened is None and 3<=past.failures<DEPTH
                and witness is True and changed and result.status==200):
            return past._replace(last=at,key=result.after,opened=at)
    if (past is not None and past.opened is not None and not changed and witness is None
            and call.method=='GET' and call.kind==CATALOG and result.status is not None
            and 200<=result.status<300 and past.failures+past.reads+1<DEPTH):
        return past._replace(last=at,reads=past.reads+1)
    return None


class Ratios:
    def __init__(self, intervals):
        data = tuple(intervals)
        if not data or any(type(x) is not int or x<=0 for pair in data for x in pair):
            raise ValueError('invalid duration pair')
        self.values = tuple(sorted(Fraction(t,d) for t,d in data))

    def counts(self,x,y,d):
        if not (type(x) is type(y) is type(d) is int and 0<=x<y and d>0):
            raise ValueError('invalid ages')
        left = bisect_right(self.values,Fraction(x,d))
        return len(self.values)-left,bisect_right(self.values,Fraction(y,d))-left


def small(tables,x,y,d):
    if len(tables)!=2:
        raise ValueError('two independent partitions required')
    return all(n>0 and 20*(k+1)<=n+1 for n,k in (t.counts(x,y,d) for t in tables))


class Estimate(NamedTuple):
    baseline: int
    risk: int
    scaled: int
    both: int
    either: int
    shorter: int
    longer: int
    available: int


def proposal(old,chain,past,at,tables):
    raw = old.baseline
    if (chain is None or past is None or past.opened is None or past.reads<1 or
            past.failures+1+past.reads+1>DEPTH or
            (chain.key,chain.service,chain.opened,chain.last,chain.reads)!=
            (past.key,past.service,past.opened,past.last,past.reads)):
        return Estimate(raw,old.risk,raw,raw,old.risk,raw,raw,0)
    x,y,d = past.last-past.opened,at-past.opened,past.opened-past.start
    base = small(tables,x,y,d)
    for k in (9,11):
        if small(tables,k*x,k*y,k*d)!=base:
            raise ValueError('inconsistent units')
    def vote(yes):
        return SURVEY if yes else raw
    prior = old.risk==SURVEY
    return Estimate(raw,old.risk,vote(base),vote(base and prior),vote(base or prior),
                    vote(small(tables,9*x,9*y,10*d)),vote(small(tables,11*x,11*y,10*d)),1)


class RelativeRisk(TransitionRisk):
    def __init__(self,model,rules,*,tables,relative):
        super().__init__(model,rules,tables=tables)
        self.relative = relative
        self.duration = [None,None]

    def _commit(self):
        lanes = [[],[]]
        for raw,(_,_,row) in zip(self._raw,self._closed,strict=True):
            lanes[row[0]].append(raw)
        for i,batch in enumerate(lanes):
            if batch:
                self.duration[i] = (advance(self.duration[i],self.tracker.tick,*batch[0])
                                    if len(batch)==1 else None)
        super()._commit()

    def chain(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        old = super().chain(at,q,receipts,notes=notes,notice=notice,change=change,proof=proof)
        if old.sliding==old.baseline:
            return proposal(old,None,None,at,self.relative)
        lane = self.tracker.live[q.before][0]
        return proposal(old,self._chains[lane],self.duration[lane],at,self.relative)
