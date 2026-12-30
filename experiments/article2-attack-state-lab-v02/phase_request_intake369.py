"""Passive pre-service observation in a trusted process. No authorization.

One dispatcher per synchronous, sequential worker. Jobs are strictly
nested in the lifetime of that worker and cannot outlive or delegate
their requests. Binding is a one-use local token with a matching route.
"""
from secrets import token_hex
from threading import Lock
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_exclusions import Stream


class Message(NamedTuple):
    route: tuple
    estimates: tuple


class Inbox:
    def __init__(self):
        self._active = {}
        self._lock = Lock()

    def post(self, route, estimates):
        if (type(route) is not tuple or len(route)!=3 or
            any(type(v) is not str for v in route) or type(estimates) is not tuple or
            len(estimates) not in (0,4) or
            any(type(m) is not int or not 1<=m<=63 for m in estimates)):
            raise ValueError('incomplete route or estimate')
        ticket = token_hex(16)
        with self._lock:
            if ticket in self._active:
                raise RuntimeError('token reuse')
            self._active[ticket] = Message(route, estimates)
        return ticket

    def receive(self, ticket, route):
        if type(ticket) is not str:
            return None
        with self._lock:
            message = self._active.pop(ticket, None)
        if message is None or message.route != route:
            return None
        return message.estimates, perf_counter_ns()

    def empty(self):
        with self._lock:
            return not self._active


class Intake:
    """Issue before transmission, update only after a response.

    The first two outputs share their predictions. The last two histories
    are reset by the start of a new observed job, never by a clock.
    """
    def __init__(self, source, table):
        self._source, self._table = source, table
        self._worker = Stream(source, table)
        self._total = 0
        self._job = self._pending = None

    def begin(self):
        if self._job is not None:
            raise ValueError('unexpected nested job')
        self._job = Stream(self._source,self._table), Stream(self._source,self._table)
        self._seen = 0

    def issue(self, method, op):
        if self._job is None or self._pending is not None:
            raise ValueError('missing job or unfinished request')
        base, _, calibrated = self._worker.compare(self._total, method, op)
        answers = tuple(s.issue(self._seen,method,op) for s in self._job)
        self._pending = (self._total+13)%32 < 4
        return base, calibrated, *answers

    def finish(self, status):
        if self._pending is None:
            raise ValueError('no request')
        self._worker.finish(status)
        a,b = self._job
        a.finish(status)
        b.finish(None if self._pending else status)
        self._total += 1
        self._seen += 1
        self._pending = None

    def close(self):
        if self._job is None or self._pending is not None:
            raise ValueError('absent job or unfinished request')
        self._job = None
