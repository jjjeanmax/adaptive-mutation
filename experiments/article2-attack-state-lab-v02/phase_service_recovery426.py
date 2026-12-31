"""Restore a missing *prior* operation type from an independent local service.

One job per serial cursor. Only consider server observations already
delivered to the receiver. Never issue a retrospective prediction for a
lost event. Task generation and ordinal are trusted transport inputs.
"""
from threading import Lock
from time import perf_counter_ns

from phase_request_graph402 import _check_op, _check_code
from phase_request_exclusions import Stream


def _valid(key,rank):
    if (type(key) is not tuple or len(key)!=2 or
            any(type(n) is not int or n<=0 for n in key) or
            type(rank) is not int or rank<0):
        raise ValueError('invalid generation or ordinal')


class Receipts:
    """The trusted listener supplies a type after checking a one-use route.

    Keep only the latest accepted position per worker. Expired generations,
    duplicates and reordered older positions cannot overwrite it.
    """
    def __init__(self, clock=perf_counter_ns):
        self._clock = clock
        self._last = {}
        self._lock = Lock()

    def arrived(self,key,rank,op):
        _valid(key,rank)
        _check_op(op)
        with self._lock:
            now = self._clock()
            old = self._last.get(key[0])
            if old and ((key[1],rank)<=old[:2] or now<old[3]):
                raise ValueError('out of order or stale observation')
            self._last[key[0]] = (key[1],rank,op,now)
            return now

    def snapshot(self,key,rank,lags=(0,)):
        _valid(key,rank)
        if not lags or any(type(n) is not int or n<0 for n in lags):
            raise ValueError('invalid lag')
        with self._lock:
            t = self._clock()
            v = self._last.get(key[0])
            ok = v is not None and v[:2]==(key[1],rank-1)
            return (t, *(v[2] if ok and v[3]+d<t else None for d in lags))


def verb(op):
    _check_op(op)
    return 'GET' if op in 'GDCRX' else 'POST'


def restrict(before, candidate):
    if (before.bit_count()>1 and candidate.bit_count()==1 and candidate&before):
        return candidate
    return before


class Repair:
    """At most one immediately preceding operation can be inserted.

    Present a gap as a jump in ordinal to the original predictor, unless a
    timely type is available. The response is always unknown for insertions.
    """
    def __init__(self,source,calibration):
        self._source = Stream(source,calibration)
        self.next = 0
        self.pending = None
        self.intact = True

    def issue(self,rank,op,*,prior=None,witness=False):
        if (type(rank) is not int or rank<self.next or self.pending is not None
                or type(witness) is not bool):
            raise ValueError('bad serial state')
        method=verb(op)
        gap=rank>self.next
        if prior is not None:
            if not gap:
                raise ValueError('no position missing')
            self._source.issue(rank-1,verb(prior),prior)
            self._source.finish(None)
        self.intact = self.intact and not gap
        mask=self._source.issue(rank,method,op)
        self.pending=rank
        return mask|5 if self.intact and witness and not mask&4 else mask

    def finish(self,code):
        if self.pending is None:
            raise ValueError('no visible operation')
        _check_code(code)
        self._source.finish(code)
        self.next=self.pending+1
        self.pending=None
