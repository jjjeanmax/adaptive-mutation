"""Passive diagnostic for a serial executor lane inside one parent task.

Only extend an existing singleton CROSS when the *whole* child prefix
matches a verified routine example. An invocation is not evidence of
intent. Authentication and complete delivery are caller responsibilities.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, key, query_ok
from phase_request_routine_history import CROSS, ROUTINE, Window
from phase_request_routine_prefix import signature
from phase_request_streaming import Completed, Intake, status


class Invocation(NamedTuple):
    scope: tuple
    field: Intake
    generation: int
    arrived: int


class Decision(NamedTuple):
    phases: int
    started: bool = False
    supported: bool = False


def _scope(s):
    return (type(s) is tuple and len(s)==3 and key(s[0]) and key(s[1])
            and type(s[2]) is int and s[2]>0)


def _request(f):
    return (type(f) is Intake and query_ok(f.query)
            and type(f.service) is int and f.service>=0)


class InvocationPrefix:
    """One trusted serial lane. No phase, timing or intent label in notices.

    The first recorded generation is the parent work. Later generations
    enable the additional check. Loss of continuity disables matching
    until a fresh valid start. Never derive a boundary from a gap.
    """

    def __init__(self, scope, lane, routines):
        book = frozenset(routines)
        if not _scope(scope) or not key(lane) or any(
                type(w) is not Window or not w.steps for w in book):
            raise ValueError('bad scope, lane or routine book')
        self.scope, self.lane = scope, lane
        self._book = book
        self._depth = max((len(w.steps) for w in book), default=0)
        self._generation = 0
        self._seen = set()
        self._last = None
        self._at = -1
        self._steps = None
        self._valid = True

    def _accept(self, field, tick, batch, verified):
        if verified is not True or type(batch) is not tuple or len(batch)!=1:
            return False
        mark = batch[0]
        return (type(mark) is Invocation and _scope(mark.scope)
                and mark.scope==self.scope and _request(mark.field)
                and mark.field==field and type(mark.generation) is int
                and mark.generation==self._generation+1
                and type(mark.arrived) is int and self._at<mark.arrived<tick
                and tick-mark.arrived<LIMIT)

    def issue(self, field, tick, phases, notices, prior, *, verified, complete):
        """prior holds the previous server and recipient events, if available."""
        if type(phases) is not int or not 1<=phases<=ALL:
            phases = ALL
        if not (self._valid and _request(field) and field.query.before==self.lane
                and field.query.request not in self._seen
                and type(tick) is int and tick>self._at):
            self._valid = False
            return Decision(phases)
        self._seen.add(field.query.request)
        started = complete is True and self._accept(field,tick,notices,verified)
        if started:
            self._generation += 1
            self._steps = () if self._generation>1 else None
        elif (complete is not True or verified is not True
              or type(notices) is not tuple or notices or tick-self._at>LIMIT):
            self._steps = None
        elif self._steps is not None:
            self._steps = self._append(prior,tick)
        self._last, self._at = field, tick
        supported = signature(field.query.method,field.service,self._steps) in self._book
        if supported and phases==CROSS:
            phases |= ROUTINE
        return Decision(phases,started,supported)

    def _append(self, prior, tick):
        if type(prior) is not tuple or len(prior)!=2 or len(self._steps)>=self._depth:
            return None
        event, receipt = prior
        code = status(event,receipt,tick,verified=True)
        if (code is None or event.scope!=self.scope
                or event.request!=self._last.query.request
                or event.before!=self.lane or event.after!=self.lane
                or not self._at<=event.arrived<=receipt.arrived):
            return None
        return (*self._steps,(self._last.query.method,code,self._last.service))
