"""Passive local invalidation for one enrolled generation at a time per line.

Only the live runtime may associate an empty pipe with a generation. Every
transfer must duplicate the writer before releasing the predecessor. An EOF
by itself cannot prove that promise, success, a phase, or continued activity.
The observer owns the read end. The caller owns all copies of the write end.
"""
from typing import NamedTuple
from time import perf_counter_ns
import os


class Generation(NamedTuple):
    session: int
    line: int
    version: int


class Signal(NamedTuple):
    task: Generation
    observed: int


class Receipt(NamedTuple):
    state: str
    received: int
    registered: int | None


def _valid(task):
    return type(task) is Generation and all(type(x) is int and x >= 0 for x in task)


class LastWriter:
    """One reader. No poll loop, end message or number of participants."""

    def __init__(self, task, *, clock=perf_counter_ns):
        if not _valid(task):
            raise ValueError('invalid generation')
        self.task = task
        self.clock = clock
        self._read, self._writer = os.pipe()

    def take_writer(self):
        if self._writer is None:
            raise RuntimeError('writer already transferred')
        fd, self._writer = self._writer, None
        return fd

    def observe(self):
        if self._writer is not None or self._read is None:
            raise RuntimeError('one observer after writer transfer required')
        fd, self._read = self._read, None
        try:
            if os.read(fd, 1) != b'':
                return None
            return Signal(self.task, self.clock())
        except OSError:
            return None
        finally:
            os.close(fd)

    def close(self):
        """Close unused ends only. Never cancel an active read from another thread."""
        for fd in (self._read, self._writer):
            if fd is not None:
                os.close(fd)
        self._read = self._writer = None


class Receiver:
    """Single serialized consumer. A retained entry gives no proof of liveness."""

    def __init__(self, *, clock=perf_counter_ns):
        self.clock = clock
        self._current = {}
        self._last = -1

    def _time(self):
        t = self.clock()
        if type(t) is not int or t < self._last or t < 0:
            raise RuntimeError('invalid monotonic clock')
        self._last = t
        return t

    def install(self, task, *, assured):
        if not _valid(task) or type(assured) is not bool:
            raise ValueError('invalid generation or incomplete assurance')
        binding = task.session,task.line
        previous = self._current.get(binding)
        if previous is not None and task.version <= previous[0]:
            raise ValueError('generation reused or out of order')
        started = self._time()
        self._current[binding] = task.version,started,assured,True
        return started

    def retained(self, task):
        if not _valid(task):
            return False
        state = self._current.get((task.session,task.line))
        return state is not None and state[0]==task.version and state[3]

    def receive(self, signal):
        at = self._time()
        if type(signal) is not Signal or not _valid(signal.task):
            return Receipt('invalid',at,None)
        task = signal.task
        if not self.retained(task):
            return Receipt('foreign_or_closed',at,None)
        binding = task.session,task.line
        version,started,assured,_ = self._current[binding]
        if type(signal.observed) is not int or not started <= signal.observed <= at:
            return Receipt('invalid_time',at,None)
        if not assured:
            return Receipt('unverified',at,None)
        self._current[binding] = version,started,assured,False
        return Receipt('withdrawn',at,self._time())
