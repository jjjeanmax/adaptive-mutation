"""Retire an exact enrollment, never translate pool closure into a phase.

Assumes exclusive ownership of the pool, no more legal submissions after
the scheduling group exits, and no work transferred to another executor.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from time import perf_counter_ns


class Enrollment:
    """Opaque identity allocated once by a trusted local dispatcher."""
    __slots__ = ()


class Receiver:
    def __init__(self):
        self._active = set()
        self._lock = Lock()

    def enroll(self):
        key = Enrollment()
        with self._lock:
            self._active.add(key)
        return key

    def retained(self, key):
        with self._lock:
            return key in self._active

    def receive(self, key):
        with self._lock:
            if key not in self._active:
                return None
            self._active.remove(key)
            return perf_counter_ns()


class Dedicated:
    """Run drain on a separate supervisor thread, never a worker of pool."""
    def __init__(self):
        self.pool = ThreadPoolExecutor(max_workers=1)
        self._closing = False
        self._lock = Lock()

    def drain(self, notify):
        if not callable(notify):
            raise TypeError('missing completion recipient')
        with self._lock:
            if self._closing:
                raise RuntimeError('already draining')
            self._closing = True
        self.pool.shutdown(wait=True, cancel_futures=False)
        notify()
