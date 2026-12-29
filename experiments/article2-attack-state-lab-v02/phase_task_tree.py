"""Passive retirement of one version of a dedicated numerical process tree.

A trusted local scheduler assigns the sole root before work, forbids outside
enrolments, and attests all delegation stays within the group. No pooling,
hand-off to a different scheduler, or shared job. An empty group is evidence
of termination only, never of success, benign intent, or a new phase.
"""
from typing import NamedTuple
from phase_task_completion import ALL, CompletionObserver, Task, _time, _valid


class Census(NamedTuple):
    task: Task
    token: str
    observed: int
    total: int
    active: int


class End(NamedTuple):
    task: Task
    token: str
    source: int
    issued: int


def _counts(c):
    return (type(c) is Census and _valid(c.task) and type(c.token) is str
            and 0 < len(c.token) <= 128 and bool(c.token.strip())
            and _time(c.observed) and type(c.total) is int and c.total >= 1
            and type(c.active) is int and 0 <= c.active <= c.total)


class Tree:
    """One serialized observer. A missing sample never advances the state."""

    def __init__(self, initial, *, confined):
        if (confined is not True or not _counts(initial)
                or initial.active != 1 or initial.total != 1):
            raise ValueError('one healthy root with confined delegation required')
        self.start = self.last = initial
        self.invalid = False
        self.source = None
        self.sent = False

    def observe(self, sample):
        if self.invalid or sample is None:
            return False
        old = self.last
        if (not _counts(sample) or sample.task != old.task or sample.token != old.token
                or sample.observed < old.observed or sample.total < old.total
                or sample.total-sample.active < old.total-old.active
                or (old.active == 0 and sample.total != old.total)):
            self.invalid = True
            return False
        self.last = sample
        if sample.active or self.sent:
            return False
        if self.source is None:
            self.source = sample.observed
        return True

    def emit(self, issued):
        if (self.invalid or self.sent or self.source is None
                or not _time(issued) or issued < self.last.observed):
            return None
        self.sent = True
        return End(self.start.task, self.start.token, self.source, issued)


class Receiver:
    """Version-specific sink. Equality invalidates a strict timing claim.

    A bound end always withdraws the estimate, including when timestamps tie.
    The original phase set is kept for audit. Silence is never a new answer.
    """
    def __init__(self, initial, mask, expires):
        Tree(initial, confined=True)
        if (type(mask) is not int or not 1 <= mask <= ALL
                or not _time(expires) or expires <= initial.observed):
            raise ValueError('invalid phase or deadline')
        self.initial, self.mask, self.expires = initial, mask, expires
        self.observer = CompletionObserver(initial.task)
        self.accepted = None

    def receive(self, message, at):
        ref = self.initial
        if (type(message) is not End or not _valid(message.task)
                or message.task != ref.task or type(message.token) is not str
                or message.token != ref.token or not _time(message.source)
                or not _time(message.issued) or not _time(at)
                or not ref.observed <= message.source <= message.issued <= at
                or self.accepted is not None):
            return False
        self.observer.finish(message.task, message.source, at)
        self.accepted = at
        return True

    def status(self, now):
        result = self.observer.review(self.initial.task, self.mask, now)
        if self.accepted is not None:
            return ALL, 'retired' if result.status == 'completed' else 'coincident'
        if now >= self.expires:
            return ALL, 'expired'
        return self.mask, 'unverified'
