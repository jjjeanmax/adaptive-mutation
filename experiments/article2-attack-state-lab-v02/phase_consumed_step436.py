"""Passive task selection from an executor's consumption of a predecessor.

The run-time owns the store. A receipt refers to the one committed step
consumed by the accepted call, not to the newest call on a transport.
Use only with serial task steps, no forks and a trusted admission log.
"""
from functools import reduce
from operator import or_
from typing import NamedTuple

from phase_request_graph402 import ALL, _check_op, _check_code


class Receipt(NamedTuple):
    intake: int
    operation: str
    step: int
    commit: int


class Answer(NamedTuple):
    step: int | None
    mask: int


UNKNOWN = Answer(None, ALL)


class Frontier:
    """Independent step histories. Retire a consumed continuation exactly once.

    No phase, next status, route designation or client identity may be used
    to select the history. A gap at admission invalidates the whole frontier,
    since any one of its members may already have been consumed.
    """
    def __init__(self, model):
        self.model = model
        self.live = {}
        self.high = 0
        self.serial = 0
        self.valid = True

    def append(self, step, commit, prior=()):
        if (not self.valid or type(step) is not int or step <= self.high
                or type(commit) is not int or commit <= 0
                or type(prior) is not tuple or len(prior)>3):
            raise ValueError('invalid step')
        for op, status in prior:
            _check_op(op)
            _check_code(status)
        self.live[step] = commit, prior
        self.high = step

    def choose(self, intake, op, receipt):
        _check_op(op)
        if not self.valid:
            return UNKNOWN
        candidates = tuple(self.live.values())
        if (type(intake) is not int or intake != self.serial + 1
                or type(receipt) is not Receipt
                or any(type(v) is not int for v in (receipt.intake, receipt.step, receipt.commit))
                or receipt.intake != intake or receipt.operation != op
                or receipt.step not in self.live or self.live[receipt.step][0] != receipt.commit):
            self.live.clear()
            self.valid = False
            if receipt is None and type(intake) is int and intake == self.serial+1 and candidates:
                return Answer(None, reduce(or_, (self.model.table.get((h,op),ALL)
                                                 for _,h in candidates)))
            return UNKNOWN
        self.serial = intake
        _, history = self.live.pop(receipt.step)
        return Answer(receipt.step, self.model.table.get((history,op),ALL))
