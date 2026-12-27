"""Passive per-line refinements when the active task can be independently bound."""
from typing import NamedTuple

from phase_request_handler_history import COUNT, UNKNOWN
from phase_request_opening_scope import (History, BoundHistory, CLEAR, OTHER,
                                         extensions, widen)
from phase_request_two_lines import GAP, ALL


class Candidate(NamedTuple):
    base: int
    left: int
    right: int

    def choose(self, verified=None):
        """The verified slot has to be provided by a trusted owner at decision time."""
        if (not all(type(v) is int and 1 <= v <= ALL for v in self)
                or self.left & self.base != self.base or self.right & self.base != self.base):
            return ALL
        if type(verified) is not int or verified not in (0,1):
            return self.base
        return self[verified+1]


class PerLine(History):
    """Prepare both forecasts *before* a result or retrospective binding is seen."""
    def prepare(self, base, notice):
        if self.reason or self.open is None or type(base) is not int or not 1 <= base <= ALL:
            return Candidate(ALL, ALL, ALL)
        verb, key, paths = self.open
        if verb:
            return Candidate(base, base, base)
        out = [base, base]
        for state, index, _ in paths:
            facts = extensions(state[index].trail, self.last, 'GET', key//COUNT, notice)
            out[index] |= widen(base, facts)
        return Candidate(base, *out)


class Retained(BoundHistory):
    """Only for a service where *every* successful opening rotates its alias.

    A hidden POST may have invalidated the previous context. After that
    observation we retain its potential effect solely for widening q1. This
    cannot establish access, recover a status, or authorize a new action.
    No successful opening can be inferred from equality of aliases.
    """
    def close_checked(self, at, rows):
        if type(rows) is not tuple:
            raise ValueError('a complete group is required')
        projected = []
        for lane, method, service, event, kind, witness, rotated, status in rows:
            if (type(lane) is not int or lane not in (0,1)
                    or type(rotated) is not bool):
                raise ValueError('invalid binding')
            past = self.trails[lane]
            if (method == 'POST' and type(event) is int and event == CLEAR
                    and type(kind) is int and kind == UNKNOWN and witness is None
                    and not rotated and status is None and past.opened >= 0
                    and past.service == service and 0 < at-past.last <= GAP):
                event = OTHER
            projected.append((lane,method,service,event))
        self.close(at,tuple(projected))
