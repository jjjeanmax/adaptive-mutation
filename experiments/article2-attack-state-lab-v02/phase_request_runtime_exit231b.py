"""Passive retirement of an assignment when its own Future finishes.

One bounded registry per authenticated session. The caller attests that one
Future represents the complete lifetime of one specific operation version.
Do not use a parent Future if it can delegate work beyond its own lifetime.
One owner thread registers jobs and consumes notifications. Worker callbacks
only publish receipts. Nothing here inspects application output or actuates.
"""
from concurrent.futures import Future
from math import isfinite
from queue import Empty, SimpleQueue
from time import perf_counter_ns as now
from typing import NamedTuple

from phase_task_completion import ALL, CompletionObserver, Review, Task, _valid


class Signal(NamedTuple):
    task: Task
    observed_ns: int


class RuntimeExits:
    """Only exact callback receipts may withdraw the registered version.

    The registry keeps all bindings until the session closes, so late
    arrivals cannot accidentally resolve through the most recent version.
    """

    def __init__(self, *, capacity=256, margin_ns=0):
        if type(capacity) is not int or capacity < 1:
            raise ValueError('invalid session capacity')
        if type(margin_ns) is not int or margin_ns < 0:
            raise ValueError('invalid margin')
        self._capacity = capacity
        self._margin = margin_ns
        self._observers = {}
        self._received = {}
        self._publishers = {}
        self._queue = SimpleQueue()

    def register(self, task, future):
        observer = CompletionObserver(task, margin_ns=self._margin)
        if type(future) is not Future:
            raise ValueError('expected a dedicated Future')
        if len(self._observers) >= self._capacity:
            raise ValueError('session full')
        if task in self._observers or future in self._publishers:
            raise ValueError('each assignment and Future must be unique')
        if self._observers:
            first = next(iter(self._observers))
            if task.session != first.session or task.clock != first.clock:
                raise ValueError('unrelated session or clock')
        self._observers[task] = observer
        self._publishers[future] = task
        queue = self._queue

        def on_exit(done):
            queue.put((done, Signal(task, now())))

        # A Future already done at registration triggers this synchronously.
        future.add_done_callback(on_exit)

    def receive(self, timeout=0):
        """Independent event loop. No application request is required."""
        if type(timeout) not in (int, float) or not isfinite(timeout) or timeout < 0:
            raise ValueError('invalid wait')
        try:
            future, signal = self._queue.get(timeout=timeout)
        except Empty:
            return None
        if self._publishers.get(future) != signal.task or not future.done():
            return None
        self._received[signal.task] = signal
        return signal

    def deliver(self, signal):
        """Reject foreign, relabelled and already consumed receipts."""
        if type(signal) is not Signal or not _valid(signal.task):
            return None
        observer = self._observers.get(signal.task)
        if observer is None or self._received.get(signal.task) is not signal:
            return None
        del self._received[signal.task]
        return observer.finish(signal.task, signal.observed_ns, now())

    def review(self, task, mask):
        checked = now()
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('invalid mask')
        if not _valid(task) or task not in self._observers:
            return Review(mask, ALL, 'unbound', checked)
        return self._observers[task].review(task, mask, checked)
