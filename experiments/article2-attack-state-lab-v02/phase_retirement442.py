"""Passive diagnostic for the first operation after endpoint retirement.

An adapter binds each retirement to a particular service generation. The
registration clock is common to the switch and completion logs. A late reply
is not evidence that the retired service rejected the previous operation.
Each cursor belongs to one ordered task. Drop it on a missing operation.
"""
from collections import defaultdict
from math import isfinite

from phase_request_graph402 import ALL, _check_op
from phase_short_memory424 import ShortMemory


def _time(value):
    if type(value) not in (int, float) or not isfinite(value) or value < 0:
        raise ValueError('invalid registration time')
    return value


def observed(previous_target, registered, retired_target, delivered):
    """True only for a matching retirement delivered before registration."""
    _time(registered)
    if retired_target is None and delivered is None:
        return False
    if type(retired_target) is not str or not retired_target:
        raise ValueError('missing retired generation')
    return _time(delivered) < registered and previous_target == retired_target


class Retirement:
    def __init__(self, base, labelled_lines):
        if not isinstance(base, ShortMemory) or base.depth != 3:
            raise ValueError('three completed operations required')
        counts = defaultdict(int)
        for line in labelled_lines:
            window = ()
            for op, _, phase in line:
                _check_op(op)
                if type(phase) is not int or phase not in range(6):
                    raise ValueError('invalid training phase')
                window = (*window, op)[-3:]
                if len(window) == 3:
                    counts[window] |= 1 << phase
        self.gate = frozenset(key for key, mask in counts.items() if not mask & 1)
        self.base = base

    def eligible(self, history):
        return tuple(op for op, _ in history) in self.gate

    def answer(self, history, op, retired):
        _check_op(op)
        if type(retired) is not bool:
            raise ValueError('invalid retirement observation')
        if retired and self.eligible(history):
            return 2
        return self.base.table.get((history, op), ALL)

    def cursor(self):
        return Stream(self)


class Stream:
    def __init__(self, model):
        self.model = model
        self.lane = model.base.cursor()
        self.previous = False

    def issue(self, number, op):
        self.lane.issue(number, op)
        return self.model.answer(self.lane.history, op, self.previous)

    def finish(self, number, status, retired=False):
        if type(number) is not int or number != self.lane.next or type(retired) is not bool:
            raise ValueError('invalid completion')
        self.lane.finish(status)
        self.previous = retired
