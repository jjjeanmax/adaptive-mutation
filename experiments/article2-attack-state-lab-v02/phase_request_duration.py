"""Passive duration sensitivity on previously committed request lineages.

A long run can widen a checked mask. It cannot certify a new phase, prove
purpose, or tell the consumer whether the service is still running.
Timestamps must be integer nanoseconds from one intake clock.
"""
from typing import NamedTuple
from time import perf_counter_ns
from phase_request_history import ALL, LIMIT, query_ok
from phase_request_sequence import Sequence


class Interval(NamedTuple):
    method: str
    start: int
    end: int
    count: int


class Answers(NamedTuple):
    checked: int = ALL
    cautious: int = ALL
    hypothesis: int = ALL
    widened_hypothesis: int = ALL


def extend(prior, method, at):
    if (prior is None or prior.method!=method or at-prior.end>LIMIT):
        return Interval(method,at,at,1)
    return Interval(method,prior.start,at,prior.count+1)


def widen(mask,age,limits):
    """Only add a competing explanation. Retain all original alternatives."""
    if type(mask) is not int or not 0<mask<=ALL or type(age) is not int or age<0:
        return ALL
    if mask==1 or mask.bit_count()!=1:
        return mask
    i = mask.bit_length()-1
    if age<limits[i-1]:
        return mask
    # In a long series, completion and a next stage are both possible.
    return mask|1|(mask<<1 if i<5 else 0)


class Durations:
    """One trusted serialized owner per namespace. Never controls a service."""
    def __init__(self,model,extra,limits):
        if not (type(limits) is tuple and len(limits)==5
                and all(type(t) is int and t>0 for t in limits)):
            raise ValueError('five positive time limits required')
        self.base = Sequence(model,extra)
        self.limits = limits
        self.last = {}
        self.valid = True
        self._bound = {}
        self._pending = {}

    @property
    def version(self):
        return self.base.version if self.valid else None

    def _consistent(self,sid):
        if sid not in self.base.rows:
            return sid not in self.last and sid not in self._bound
        pair = self._bound.get(sid)
        return (type(pair) is tuple and len(pair)==2 and pair[0] is self.base.rows[sid]
                and type(pair[1]) is Interval and self.last.get(sid) is pair[1])

    def read(self,version,tick,q,current,start,live,recipient,active,opened,still_live,
             service,actual_service):
        if not (self.valid and query_ok(q) and self._consistent(q.before)):
            self.valid = False
            return Answers()
        previous = self.last.get(q.before)
        out = self.base.read(version,tick,q,current,start,live,recipient,active,opened,
                             still_live,service,actual_service)
        if not (self.base.valid and q.request in self.base.pending):
            self.valid = False
            return Answers()
        self._pending[q.request] = (q,previous)
        span = extend(previous,q.method,tick)
        age = tick-span.start
        safe = widen(out.checked,age,self.limits)
        conditional = widen(out.conditional,age,self.limits)
        if not start<=perf_counter_ns()<start+LIMIT:
            return Answers()
        return Answers(out.checked,safe,out.conditional,conditional)

    def finish(self,tick,group,*,complete):
        if not (self.valid and self._pending.keys()==self.base.pending.keys()
                and all(self._consistent(q.before) and self.last.get(q.before) is prev
                        and self.base.pending[k][0] is q
                        for k,(q,prev) in self._pending.items())
                and self.base.finish(tick,group,complete=complete)):
            self.valid = False
            return False
        for item,_ in group:
            q = item.query
            prev = self.last.pop(q.before,None)
            self._bound.pop(q.before,None)
            span = extend(prev,q.method,tick)
            self.last[item.after] = span
        # A later completion in this timestamp group may already have retired
        # the intermediate key. Bind only the final live keys after the batch.
        for item,_ in group:
            sid = item.after
            if sid in self.last:
                self._bound[sid] = (self.base.rows[sid],self.last[sid])
        self._pending.clear()
        return True
