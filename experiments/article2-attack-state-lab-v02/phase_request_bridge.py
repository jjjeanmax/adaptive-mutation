"""Passive request inference during a reported loss of current fields.

One observer per independently verified assignment version. Entry is known
even when the fields are missing. Never authorize from a forecast. No
estimate made on a missing event is fed back as positive evidence.
"""
from typing import NamedTuple

from phase_request_history import Query, ALL, LIMIT
from phase_request_series import advance
from phase_request_continuity import Observer as Previous


class Forecast(NamedTuple):
    base: int = ALL
    last: int = ALL
    chosen: int = ALL


class Record(NamedTuple):
    query: Query
    at: int
    visible: int
    missing: bool
    margin: int = 0


class History(NamedTuple):
    method: str = ''
    since: int = 0
    at: int = 0
    vote: int = ALL
    count: int = 0

    def append(self, item):
        if item.missing:
            # Like 168, keep elapsed time since the last visible method.
            # A gap nevertheless breaks the chain of supporting votes.
            return self._replace(vote=ALL, count=0)
        method = item.query.method
        continuous = self.method == method and item.at-self.at <= LIMIT+item.margin
        bit = item.visible
        count = int(bit.bit_count()==1)
        if count and continuous and item.margin < item.at-self.at < LIMIT-item.margin and bit==self.vote:
            count = min(self.count+1, 2)
        return History(method,self.since if continuous else item.at,item.at,bit,count)

    def predict(self, now, limits, margin):
        if not self.count or not margin < now-self.at < LIMIT-margin:
            return ALL,ALL
        if self.count < 2:
            return self.vote,ALL
        if self.vote != 1 and 4*(now-self.since+margin) >= 3*limits[self.vote.bit_length()-2]:
            return self.vote,ALL
        return self.vote,self.vote


START = frozenset((History(),))


def consensus(states, tick, limits, margin=0):
    latest = both = 0
    for history in states:
        left, right = history.predict(tick,limits,margin)
        latest |= left
        both |= right
        if latest.bit_count()>1:
            break
    return Forecast(ALL,latest if latest.bit_count()==1 else ALL,
                    both if both.bit_count()==1 else ALL)


class Observer(Previous):
    def __init__(self, original, model, parent, limits, *, prepared=True, uncertainty_ns=0):
        if type(uncertainty_ns) is not int or uncertainty_ns<0:
            raise ValueError('bad clock bound')
        super().__init__(original,model,parent,limits,prepared=prepared)
        self.margin = 2*uncertainty_ns
        self.support = {}
        self.current = {}

    def _stop(self):
        self.support.clear()
        self.current.clear()
        return super()._stop()

    def _estimate(self, item):
        # The previous observer must still process the missing placeholder.
        # Its own history is never modified by the imputed estimate.
        value = super()._estimate(item).chosen
        req, name = item.query[:2]
        self.current[req] = value
        if req not in self.missing:
            return Forecast(value,value,value)
        return consensus(self.support.get(name,START),self.last,self.limits,self.margin)

    def begin(self, tick, calls, *, complete):
        values = super().begin(tick,calls,complete=complete)
        if not self.valid:
            return (Forecast(),)*len(values)
        return values

    def finish(self, links):
        pending, missing = self.pending,self.missing.copy()
        if not super().finish(links):
            return False
        calls = {item.query.request:item.query for item in pending}
        groups, targets = {},set()
        for link in links:
            req = link.request
            q = calls[req]
            rec = Record(q,self.last,self.current.pop(req),req in missing,self.margin)
            groups.setdefault(q.before,[]).append((rec,link))
            if link.after!=q.before:
                targets.add(link.after)
        for name in groups.keys()-targets:
            paths = self.support.pop(name,START)
            while name in groups:
                step = advance(paths,tuple(groups[name]))
                if step is None:
                    return self._stop()
                after,paths = step
                if after==name:
                    break
                name = after
            self.support[name] = paths
        return True
