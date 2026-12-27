"""Passive numerical consumer with an exact, local work binding.

This observer uses no future outcome, alarm, reference chronology or result.
An affirmative registration applies solely to the counter update inside the
same critical section. Its absence is never a certificate of completion.
"""
from threading import Lock
from time import perf_counter_ns as now
from typing import NamedTuple

from phase_task_completion import ALL, Review, Task, _valid


class Report(NamedTuple):
    task: Task
    status: str
    remaining: int


class Choice(NamedTuple):
    mask: int
    status: str


def message(task, review):
    if not _valid(task) or type(review) is not Review:
        raise ValueError('invalid report')
    return Report(task, review.status, review.remaining)


def project(report, target, occupied=None):
    """Pure projection. Only LocalConsumer may use the live path at handoff."""
    if (type(report) is not Report or not _valid(target) or not _valid(report.task)
            or report.task != target or type(report.status) is not str
            or type(report.remaining) is not int or not 1 <= report.remaining <= ALL):
        return Choice(ALL, 'unbound')
    if report.status == 'completed' and report.remaining == ALL:
        return Choice(ALL, 'completed')
    if report.status != 'unknown':
        return Choice(ALL, 'incomplete')
    if not _valid(occupied) or target != occupied:
        return Choice(ALL, 'unconfirmed')
    return Choice(report.remaining, 'occupied')


class LocalConsumer:
    """One trusted, nonrecycling registry per bounded session.

    The scheduler issues distinct opaque objects for each assignment. A
    worker enters after it starts and leaves before its final computation.
    All writes to the counters are performed by one consumer thread. The
    returned tuple is a trace of that write, never permission to act later.
    """

    def __init__(self):
        self._lock = Lock()
        self._live = {}
        self._used = set()
        self._seen = set()
        self._bins = [[0] * (ALL + 1) for _ in range(4)]

    def enter(self, handle, task):
        if type(handle) is not object or not _valid(task):
            raise ValueError('invalid local registration')
        with self._lock:
            if task in self._seen or handle in self._used:
                raise ValueError('duplicate lifetime')
            self._live[handle] = task
            self._used.add(handle)
            self._seen.add(task)

    def leave(self, handle):
        if type(handle) is not object:
            raise ValueError('invalid registration')
        with self._lock:
            if handle not in self._live:
                raise ValueError('unregistered lifetime')
            del self._live[handle]

    def snapshot(self, handle):
        if type(handle) is not object or not self._lock.acquire(blocking=False):
            return None
        try:
            return self._live.get(handle)
        finally:
            self._lock.release()

    def apply(self, target, report, handle, old):
        """Compare literal, all, current and copied-snapshot use at one write."""
        literal = (report.remaining if type(report) is Report
                   and type(report.remaining) is int and 1 <= report.remaining <= ALL else ALL)
        frozen = project(report, target, old)
        locked = type(handle) is object and self._lock.acquire(blocking=False)
        try:
            current = project(report, target, self._live.get(handle) if locked else None)
            masks = (literal, ALL, current.mask, frozen.mask)
            before = now()
            for counts, mask in zip(self._bins, masks):
                counts[mask] += 1
            after = now()
        finally:
            if locked:
                self._lock.release()
        return before, after, masks, current.status, frozen.status

    def totals(self):
        return [[row[8], row[ALL]] for row in self._bins]
