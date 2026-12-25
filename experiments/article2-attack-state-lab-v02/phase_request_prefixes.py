"""Passive two-caller estimation without an intake identity.

A single ordered collector observes two synchronous serial lanes. The protocol is
begin(t, method, resource, service), finish(status_or_None), then zero or more
returned(t, opaque_lane, status) records strictly before the next registration.
No current status, client alias or ground truth is a begin() argument.
One instance per complete trusted namespace. A gap retires the instance.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_history import ALL, HISTORY, Query
from phase_request_partial import resolve
from phase_request_switch import updated


class Lane(NamedTuple):
    history: tuple = ()
    last: tuple | None = None
    pending: int | None = None  # -1 means pending with unknown outcome


class Choice(NamedTuple):
    mask: int = ALL
    states: int = 0
    owners: int = 0
    reason: str = 'invalid'


def status_ok(status):
    return type(status) is int and 100 <= status <= 599


def hypothesis(model, extra, lane, method, obj, service):
    # With no auxiliary witnesses, 143C depends only on the two-bit status
    # history, equality of local resource keys, and the last service change.
    if not any(row[2] is not None for row in lane.history[-4:]):
        return ALL
    q = Query('current','local',obj,method)
    mask = resolve(model,extra,lane.history,q).guarded
    if mask in (8,32) and method=='GET' and lane.last is not None:
        if lane.last[0]!=service or lane.last[1]<4:
            mask |= 3
    return mask


class Prefixes:
    """Union over all still possible assignments, with a bounded state set."""
    def __init__(self, model, extra, *, capacity=256):
        if type(capacity) is not int or not 1<=capacity<=256:
            raise ValueError('invalid capacity')
        self.capacity = capacity
        self.states = {(Lane(),Lane())}
        self.last = -1
        self.current = None
        self.reason = None

        @lru_cache(maxsize=2048)
        def predict(lane,method,obj,service):
            return hypothesis(model,extra,lane,method,obj,service)
        self.predict = predict

    def retire(self, reason='gap'):
        self.reason = self.reason or reason
        self.states.clear()
        self.current = None
        self.predict.cache_clear()
        return Choice(reason=self.reason)

    def _time(self, tick):
        if self.reason or self.current is not None or type(tick) is not int or tick<=self.last:
            return False
        self.last = tick
        return True

    def begin(self, tick, method, obj, service):
        if (not self._time(tick) or type(method) is not str or method not in ('GET','POST')
                or type(obj) is not int or type(service) is not int or min(obj,service)<0):
            return self.retire('invalid')
        self.current = (method,obj,service)
        union, owners = 0,0
        for state in self.states:
            for index,lane in enumerate(state):
                if lane.pending is None:
                    owners |= 1<<index
                    if union!=ALL:
                        union |= self.predict(lane,method,obj,service)
        if not owners:
            return self.retire('conflict')
        return Choice(union,len(self.states),owners,'available')

    def finish(self, status):
        if self.reason or self.current is None or (status is not None and not status_ok(status)):
            self.retire('invalid')
            return False
        method,obj,service = self.current
        failed = None if status is None else int(not 200<=status<300)
        symbol = (2*int(method=='POST'),obj,failed)
        new = set()
        for state in self.states:
            for index,lane in enumerate(state):
                if lane.pending is not None:
                    continue
                following = Lane((lane.history+(symbol,))[-HISTORY:],updated(lane.last,service,method),
                                 -1 if status is None else status)
                new.add((following,state[1]) if index==0 else (state[0],following))
                if len(new)>self.capacity:
                    self.retire('capacity')
                    return False
        self.states = new
        self.current = None
        return True

    def returned(self, tick, index, status):
        if not self._time(tick) or type(index) is not int or index not in (0,1) or not status_ok(status):
            self.retire('invalid')
            return False
        new = set()
        for state in self.states:
            lane = state[index]
            if lane.pending in (-1,status):
                # No imputation. A return may remove a conflicting assignment,
                # but it cannot repair a hidden symbol in a stored history.
                free = lane._replace(pending=None)
                new.add((free,state[1]) if index==0 else (state[0],free))
        if not new:
            self.retire('conflict')
            return False
        self.states = new
        return True
