"""Passive exit receipts for a fixed pair of one-operation processes.

The local scheduler attests a one-to-one binding for the complete operation.
Never use a pool, reusable PID or a process that can delegate its work. Keep
each Process open until its exit has been consumed. Run on a single owner
thread. An exit revokes an old estimate, including after an abnormal return.
It does not classify the session, establish success, or imply q0.
"""
from math import isfinite
from multiprocessing.connection import wait
from multiprocessing.process import BaseProcess
from time import perf_counter_ns

from phase_task_completion import ALL, CompletionObserver, Review, Task, _valid


class DedicatedExits:
    """Wait for OS receipts independently of application requests.

    source_ns is the instant we first *observe* readiness, not a purported
    kernel timestamp of the exit. Never use the child's work log or result.
    """

    def __init__(self, bindings, *, margin_ns=0):
        self._observers = {}
        self._pending = {}
        self._unavailable = set()
        for task, process in bindings:
            observer = CompletionObserver(task, margin_ns=margin_ns)
            if task in self._observers or not isinstance(process, BaseProcess):
                raise ValueError('distinct task and dedicated process required')
            handle = process.sentinel
            if handle in self._pending:
                raise ValueError('reused process')
            self._observers[task] = observer
            self._pending[handle] = task, process
        if not 1 <= len(self._pending) <= 2:
            raise ValueError('one or two dedicated processes required')

    def collect(self, timeout=0):
        """Return all ready withdrawals once. No estimate waits on this call."""
        if type(timeout) not in (int, float) or not isfinite(timeout) or timeout < 0:
            raise ValueError('invalid timeout')
        for handle, (task, process) in list(self._pending.items()):
            try:
                if process.sentinel == handle:
                    continue
            except ValueError:
                pass
            # A closed handle may already refer to an unrelated process.
            self._unavailable.add(task)
            del self._pending[handle]
        if not self._pending:
            return ()
        try:
            ready = wait(tuple(self._pending), timeout=timeout)
        except OSError:
            self._unavailable.update(task for task, _ in self._pending.values())
            self._pending.clear()
            return ()
        seen = perf_counter_ns()
        notices = []
        for handle in ready:
            task, _ = self._pending.pop(handle)
            observer = self._observers[task]
            notices.append(observer.finish(task, seen, perf_counter_ns()))
        return tuple(notices)

    def review(self, task, mask):
        """Use only previously consumed receipts, with strict time margins."""
        checked = perf_counter_ns()
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('invalid phase set')
        if not _valid(task) or task not in self._observers:
            return Review(mask, ALL, 'unbound', checked)
        if task in self._unavailable:
            return Review(mask, ALL, 'unavailable', checked)
        return self._observers[task].review(task, mask, checked)
