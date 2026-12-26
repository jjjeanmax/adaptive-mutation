"""Passive task-scoped withdrawal channel for a previously issued phase set.

The caller supplies authenticated events in local arrival order on a common
clock. Instantiate once per enrolled operation. Never recycle a task key.
A missing receipt cannot establish activity, nor does an end imply q0.
"""
from typing import NamedTuple

from phase_request_history import ALL, key


class Task(NamedTuple):
    service: str
    session: str
    version: str
    scope: str
    clock: str
    operation: str


class Withdrawal(NamedTuple):
    task: Task
    source_ns: int
    available_ns: int


class Review(NamedTuple):
    original: int
    remaining: int   # prior hypothesis after veto, never an assertion of liveness
    status: str
    checked_ns: int


def _time(value):
    return type(value) is int and value >= 0


def _valid(task):
    return type(task) is Task and all(map(key, task))


class CompletionObserver:
    """Emit a withdrawal immediately. Check its availability again at handoff.

    margin_ns is an upper bound on the timestamp error per reading. At a
    check, use only receipts strictly earlier even under both error bounds.
    Unknown means no proven withdrawal yet, not permission to use a result.
    """

    def __init__(self, task, *, margin_ns=0):
        if not _valid(task) or not _time(margin_ns):
            raise ValueError('invalid task enrollment or time margin')
        self.task = task
        self.margin_ns = margin_ns
        self.last = -1
        self.withdrawal = None

    def _advance(self, at):
        if not _time(at) or at < self.last:
            raise ValueError('invalid local event order')
        self.last = at

    def finish(self, task, source_ns, available_ns):
        """Return the first receipt for this operation without waiting for a tick."""
        if not _valid(task) or task != self.task:
            return None
        if not _time(source_ns) or not _time(available_ns) or source_ns > available_ns:
            raise ValueError('invalid completion interval')
        self._advance(available_ns)
        if self.withdrawal is not None:
            return None
        self.withdrawal = Withdrawal(task, source_ns, available_ns)
        return self.withdrawal

    def review(self, task, mask, checked_ns):
        """Review one phase mask. No change to the original estimate or signals."""
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('invalid phase set')
        self._advance(checked_ns)
        if not _valid(task) or task != self.task:
            return Review(mask, ALL, 'unbound', checked_ns)
        if self.withdrawal and self.withdrawal.available_ns + 2 * self.margin_ns < checked_ns:
            return Review(mask, ALL, 'completed', checked_ns)
        return Review(mask, mask, 'unknown', checked_ns)
