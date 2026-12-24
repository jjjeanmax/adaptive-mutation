"""Passive invocation boundary for a stream of task-specific phase estimates.

One instance per enrolled executor stream, one active call at a time. The
executor assigns a strictly increasing sequence. The request owner supplies a
separate current-call key at use time. No inference of task intent from a key.
"""
from typing import NamedTuple

ALL = tuple(range(6))
DUE_NS = 250_000_000


class Invocation(NamedTuple):
    session: str
    task: str
    serial: int
    call: str


class Decision(NamedTuple):
    call: str | None = None
    phases: tuple = ALL
    expires: int | None = None


def valid(value):
    return type(value) is str and bool(value.strip())


def time_ok(value):
    return type(value) is int and value >= 0


class InvocationReceiver:
    """Never use a delayed packet to extend the lifetime of an estimate.

    'ttl' and 'open' are diagnostic controls. Only 'check' requires a
    separate binding at use. This module cannot establish its authenticity.
    A scope mismatch in the submitted task key is ignored. A collision on
    the enrolled channel with the same sequence retires that sequence.
    """
    def __init__(self, session, task, mode='check'):
        if not (valid(session) and valid(task) and mode in ('ttl','open','check')):
            raise ValueError('scope or mode')
        self.scope = (session, task)
        self.mode = mode
        self.last = -1
        self.serial = -1
        self.current = None
        self.answered = False
        self.view = Decision()

    def _time(self, at):
        if not time_ok(at) or at < self.last:
            raise ValueError('invalid clock')
        self.last = at

    def _same_scope(self, key):
        return (type(key) is Invocation and key[:2] == self.scope
                and time_ok(key.serial) and valid(key.call))

    def _claim(self, key):
        if not self._same_scope(key) or key.serial < self.serial:
            return False
        if key.serial == self.serial:
            if key != self.current:
                self.current = None
                self.view = Decision()
                return False
            return True
        self.current = key
        self.serial = key.serial
        self.answered = False
        self.view = Decision()
        return True

    def opening(self, key, received_ns):
        self._time(received_ns)
        if self.mode == 'ttl':
            return False
        return self._claim(key)

    def estimate(self, key, phases, request_ns, received_ns):
        """One estimate per invocation. Anchor expiry at the evidence cut."""
        self._time(received_ns)
        if not (time_ok(request_ns) and request_ns <= received_ns):
            raise ValueError('invalid cut')
        if not self._claim(key) or self.answered:
            return False
        self.answered = True
        if (type(phases) is not tuple or not phases
                or any(type(q) is not int or q not in ALL for q in phases)
                or tuple(sorted(set(phases))) != phases
                or received_ns >= request_ns + DUE_NS):
            self.view = Decision()
            return False
        self.view = Decision(key.call, phases, request_ns + DUE_NS)
        return True

    def read(self, at_ns, owner=None):
        self._time(at_ns)
        if self.mode == 'check' and (not self._same_scope(owner) or owner != self.current):
            return Decision()
        if self.view.expires is None or at_ns >= self.view.expires:
            return Decision()
        return self.view
