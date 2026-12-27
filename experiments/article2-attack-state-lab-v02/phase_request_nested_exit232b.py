"""Passive retirement of nested work in a bounded scheduler namespace.

A trusted local scheduler must certify the final membership and correct
generation binding. A matching count alone cannot detect a substituted
child. One serialized receiver, any worker threads. No result or label
access. Closing a Future does not establish operational success.
"""
from concurrent.futures import Future
from queue import Empty, SimpleQueue
from time import perf_counter_ns as now
from typing import NamedTuple

from phase_task_completion import ALL, CompletionObserver, Review, Task, _valid


class Notice(NamedTuple):
    task: Task
    index: int
    at: int


class NestedExits:
    """One bounded period. Keep exact Future and version identities until teardown."""

    def __init__(self):
        self._jobs = {}
        self._owners = set()
        self._queue = SimpleQueue()
        self._issued = {}
        self._confirmed = {}

    def register(self, task, futures, *, certified_size, subscribed):
        """Freeze only after scheduler closure. None indicates no certificate."""
        observer = CompletionObserver(task)
        if task in self._jobs or len(self._jobs) >= 128:
            raise ValueError('duplicate generation or full period')
        if self._jobs:
            first = next(iter(self._jobs))
            if task.session != first.session or task.clock != first.clock:
                raise ValueError('session or clock mismatch')
        if (type(futures) is not tuple or not 1 <= len(futures) <= 64
                or any(type(f) is not Future or f in self._owners for f in futures)
                or len(set(futures)) != len(futures) or type(subscribed) is not tuple
                or len(subscribed) != len(futures) or not all(type(v) is bool for v in subscribed)
                or (certified_size is not None and
                    (type(certified_size) is not int or certified_size < 1))):
            raise ValueError('invalid binding, count or subscriptions')
        self._owners.update(futures)
        self._jobs[task] = observer, futures, certified_size == len(futures)
        self._confirmed[task] = set()
        queue = self._queue
        for i, future in enumerate(futures):
            if subscribed[i]:
                def notify(done, index=i):
                    queue.put((done, Notice(task, index, now())))
                future.add_done_callback(notify)

    def receive(self, timeout=0):
        """A missing subscription or a dropped receipt conveys no completion."""
        try:
            future, signal = self._queue.get(timeout=timeout)
        except Empty:
            return None
        if self._jobs[signal.task][1][signal.index] is not future or not future.done():
            return None
        self._issued[signal.task, signal.index] = signal
        return signal

    def _record(self, task, index, observed):
        observer, futures, complete = self._jobs[task]
        seen = self._confirmed[task]
        if index in seen:
            return None
        seen.add(index)
        if complete and len(seen) == len(futures):
            return observer.finish(task, observed, now())
        return None

    def deliver(self, signal):
        if type(signal) is not Notice or not _valid(signal.task) or type(signal.index) is not int:
            return None
        key = signal.task, signal.index
        if self._issued.get(key) is not signal:
            return None
        del self._issued[key]
        return self._record(*key, signal.at)

    def refresh(self, task):
        """Read only bound Future terminal flags, never wait for a result."""
        if not _valid(task) or task not in self._jobs:
            return None
        observer, futures, complete = self._jobs[task]
        if complete and observer.withdrawal is None:
            for i, future in enumerate(futures):
                if i not in self._confirmed[task] and future.done():
                    note = self._record(task, i, now())
                    if note:
                        return note
        return None

    def review(self, task, mask):
        at = now()
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('invalid phase set')
        if not _valid(task) or task not in self._jobs:
            return Review(mask, ALL, 'unbound', at)
        observer, _, complete = self._jobs[task]
        if not complete:
            return Review(mask, ALL, 'incomplete', at)
        return observer.review(task, mask, at)
