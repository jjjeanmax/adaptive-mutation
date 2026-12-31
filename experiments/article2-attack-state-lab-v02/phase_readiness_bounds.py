"""Passive diagnostic for the pre-call boundary in PLAN394.

One instance per sequential lane and stable protocol version. Events must be
delivered in order. Never interprets absence of an event as routine activity.
A cue constrains an operation in a known client, not the intent of its user.
"""
from typing import NamedTuple


class Cue(NamedTuple):
    lower: int | None
    upper: int | None

    @property
    def due(self):
        return (self.lower is not None and self.upper is not None
                and self.lower >= self.upper + 1000)

    @property
    def alternatives(self):
        return (1 << 2) | 1 if self.due else None


class Readiness:
    """All times are local integer nanoseconds. A lost event invalidates the job."""

    def __init__(self):
        self._active = False
        self._call = None
        self._last = -1
        self._upper = None

    def _time(self, t):
        if type(t) is not int or t <= self._last:
            raise ValueError("out of order or ambiguous clock")
        self._last = t

    def _check(self, waiting=False):
        if not self._active or self._waiting != waiting or self._call is not None:
            raise ValueError("invalid event order")

    def change_version(self):
        if self._active:
            self._valid = False
        self._upper = None

    def begin(self, t):
        if self._active:
            raise ValueError("nested job")
        self._time(t)
        self._active = self._valid = True
        self._call = self._initial = self._first = self._wake = None
        self._last_read = self._repeat = None
        self._waiting = False

    def request(self, t, op):
        self._check()
        if type(op) is not str or op not in tuple("GDCXOHJR"):
            raise ValueError("unsupported operation")
        self._time(t)
        self._call = (t, op, self._wake)
        if self._valid and op == "O" and self._repeat is not None and self._wake is not None:
            # At O the earlier check must have passed. No change to a past answer.
            self._upper = (self._repeat if self._upper is None
                           else min(self._upper, self._repeat))
        if self._repeat is not None and self._wake is None:
            self._valid = False
        self._repeat = self._wake = None

    def response(self, t, code):
        if self._call is None:
            raise ValueError("no matching request")
        if code is not None and (type(code) is not int or not (code == 0 or 100 <= code <= 599)):
            raise ValueError("invalid status")
        self._time(t)
        sent, op, wake = self._call
        self._call = None
        if not self._valid or code in (None, 0, 409):
            self._valid = False
        elif self._initial is None:
            if op == "G" and code == 200:
                self._initial = t
            else:
                self._valid = False
        elif op in ("D", "C", "X"):
            if self._first is None:
                self._first = sent
            elif wake is None:
                self._valid = False
            self._last_read = sent, wake
        elif (op == "G" and code == 200 and self._last_read is not None
              and wake is None):
            self._repeat = self._last_read[0] - self._initial
        else:
            self._valid = False

    def wait(self, t):
        self._check()
        self._time(t)
        self._waiting = True
        if self._wake is not None:
            self._valid = False
        if self._valid and self._repeat is not None:
            wake = self._last_read[1]
            return Cue(None if wake is None else wake - self._first, self._upper)
        return None

    def resume(self, t):
        self._check(waiting=True)
        self._time(t)
        self._waiting = False
        self._wake = t

    def end(self, t):
        self._check()
        self._time(t)
        self._active = False
