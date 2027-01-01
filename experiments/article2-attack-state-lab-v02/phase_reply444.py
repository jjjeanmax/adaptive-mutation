"""Passive two-step estimator on a single, trusted serial task.

The service attaches a snapshot to its reply. The executor checks a
generation/revision maintained on the read side. This module does not poll
the service, infer intent from authorization or wait for a later receipt.
"""
from dataclasses import dataclass
from time import perf_counter_ns

from phase_binding443e import Key, Receipt, check
from phase_ledger443d import amend
from phase_retirement442b import ConsistentRetirement


@dataclass(frozen=True)
class Envelope:
    task: int
    receipt: Receipt


def _positive(value):
    return type(value) is int and value > 0


def live_at_use(task, key, envelope, started, received, now, revision):
    """None when either the receipt or the version at the consumer is missing."""
    if (not _positive(task) or not _positive(revision)
            or type(envelope) is not Envelope or not _positive(envelope.task)
            or envelope.task != task or type(received) is not int
            or type(now) is not int or received > now):
        return None
    return check(key, envelope.receipt, started, received, revision)


class NextLookup:
    """One reader. An explicit task handoff erases history and any receipt."""
    def __init__(self, base):
        if type(base) is not ConsistentRetirement:
            raise ValueError('expected unguarded base')
        self.base = base
        self.task = 0
        self.active = False
        self._reset()

    def _reset(self):
        self.history = ()
        self.flag = False
        self.key = None
        self.start = None
        self.received = None
        self.envelope = None

    def begin(self, task):
        if self.active or not _positive(task) or self.task >= task:
            raise ValueError('stale or overlapping task')
        self._reset()
        self.task = task
        self.active = True

    def _require(self, task):
        if not self.active or not _positive(task) or self.task != task:
            raise ValueError('wrong active task')

    def end(self, task):
        self._require(task)
        self._reset()
        self.active = False

    def completed(self, task, history, flag, key, started, received, envelope=None):
        self._require(task)
        if (type(key) is not Key or not key.valid() or type(flag) is not bool
                or type(history) is not tuple or not 1 <= len(history) <= 3
                or type(started) is not int or type(received) is not int
                or not 0 <= started <= received
                or (self.key and (key.operation <= self.key.operation or received < self.received))):
            raise ValueError('invalid completion')
        from phase_request_graph402 import _check_op, _check_code
        for op, code in history:
            _check_op(op)
            _check_code(code)
        if history[-1][0] != 'C':
            raise ValueError('expected catalog completion')
        self.history, self.flag, self.key = history, flag, key
        self.start, self.received, self.envelope = started, received, envelope

    def attach(self, task, envelope, received):
        self._require(task)
        if (self.key is None or self.envelope is not None or type(received) is not int
                or received < self.received):
            raise ValueError('unexpected receipt')
        self.envelope, self.received = envelope, received

    def issue(self, task, revision):
        self._require(task)
        live = live_at_use(task,self.key,self.envelope,self.start,self.received,
                           perf_counter_ns(),revision)
        old = self.base.answer(self.history,'G',self.flag)
        mask = amend(old,self.history,'G',self.flag,live)
        return mask, live
