"""One local phase reader and a nonblocking numerical consumer.

The worker handles immutable observations of one serial group. Only the
consumer commits numeric counts. A missing reply cannot block that commit.
The owner serializes assignment changes separately from the reader and
checks their identity again in the critical section of the actual write.
"""
from collections import Counter
from queue import Empty, SimpleQueue
from threading import Lock, Thread
from time import perf_counter_ns

from phase_request_prepared_receiver import PreparedReceiver
from phase_request_revision_receiver import Application, Revision, UNKNOWN, valid
from phase_request_entry_observer import name, natural


class _Batch:
    def __init__(self, events, samples, start, stamps, shared):
        self.events = events
        self.samples = samples
        self.start = start
        self.stamps = stamps
        self.shared = shared
        self.mail = SimpleQueue()
        self.result = None
        self.arrival = None
        self.taken = set()


def _reader(jobs, receiver, clock):
    while True:
        job = jobs.get()
        if job is None:
            return
        try:
            answers = receiver.begin(job.events, job.samples, job.start)
            job.mail.put((answers, clock()))
        except Exception as exc:
            job.mail.put(exc)


class ConcurrentReceiver:
    """Single consuming thread. Replacements, revocation and loss may race it.

    The caller holds all event data stable through finish. Only finish may wait
    for the forecast for auditing and history. Never reuse a failed receiver.
    """

    def __init__(self, seats, model, operands, opened, assignments, shared,
                 *, clock=perf_counter_ns):
        self._inner = PreparedReceiver(seats, model, operands, opened, assignments,
                                       shared, clock=clock)
        self.frames = self._inner.frames
        self._tasks = [Revision(0, v) for v in assignments]
        self._shared = Revision(0, shared)
        self._changes = Lock()
        self._clock = clock
        self._online = True
        self._cancelled = set()
        self._misses = Counter()
        self._current = None
        self._closed = False
        self._last = -1
        self._jobs = SimpleQueue()
        self._thread = Thread(target=_reader, args=(self._jobs, self._inner, clock),
                              daemon=True)
        self._thread.start()

    @property
    def optimized(self):
        return self._inner.optimized

    def replace(self, frame, value):
        with self._changes:
            k = self._inner._index(frame)
            if not valid(value):
                raise ValueError('invalid assignment')
            self._tasks[k] = Revision(self._tasks[k].number+1, value)

    def replace_shared(self, value):
        with self._changes:
            if not valid(value):
                raise ValueError('invalid shared assignment')
            self._shared = Revision(self._shared.number+1, value)

    def revoke(self, token):
        with self._changes:
            if name(token):
                self._cancelled.add(token)
            else:
                self._online = False

    def disconnect(self):
        with self._changes:
            self._online = False

    def submit(self, events, samples, start):
        with self._changes:
            if (self._closed or self._current is not None
                    or not natural(start) or start < self._last):
                raise ValueError('invalid group or start time')
            job = _Batch(events, samples, start, tuple(self._tasks), self._shared)
            # No previous forecast is in flight. Sync even if a revoked
            # assignment was restored between two successive groups.
            self._inner._tasks = list(job.stamps)
            self._inner._shared = job.shared
            self._current = job
            self._last = start
            self._jobs.put(job)
            return job

    def _active(self, job):
        if self._closed or job is None or self._current is not job:
            raise ValueError('unbound group')

    def _receive(self, job, audit):
        self._active(job)
        if job.result is None:
            try:
                reply = job.mail.get(timeout=30) if audit else job.mail.get_nowait()
            except Empty:
                if audit:
                    raise TimeoutError('no audit from phase reader')
                return None
            if isinstance(reply, Exception):
                self.disconnect()
                raise RuntimeError('invalid observation group') from reply
            arrival = self._clock()
            if not job.start <= reply[1] <= arrival or arrival < self._last:
                self.disconnect()
                raise ValueError('invalid reception time')
            job.result = reply
            if not audit:
                self._last = job.arrival = arrival
        return job.arrival

    def probe(self, job):
        """Time of first successful copy. A proposal alone is never permission."""
        return self._receive(job, False)

    def record(self, job, token, frame, operand, length):
        self._active(job)
        if not natural(length) or not name(token):
            raise ValueError('invalid count or token')
        with self._changes:
            if token in job.taken:
                raise ValueError('position was already accounted')
            job.taken.add(token)
            if job.arrival is None:
                # The reader can be computing here. Do not enter its lock.
                used = self._clock()
                self._misses[-1, UNKNOWN] += length
                done = self._clock()
                value = Application(-1, used, done, False, UNKNOWN)
            else:
                k = self._inner._index(frame)
                if (not self._online or token in self._cancelled
                        or self._tasks[k] is not job.stamps[k]
                        or job.shared is not self._shared
                        or self._tasks[k].value is None or self._shared.value is None):
                    self._inner.revoke(token)
                value = self._inner.record(token, frame, operand, length)
            if (not self._last <= value.used <= value.done or
                    (job.arrival is not None and not self._last <= value.checked <= value.used)):
                self._online = False
                raise ValueError('nonmonotone consumer clock')
            self._last = value.done
            return value

    def finish(self, job, close):
        self._receive(job, True)
        stamp = self._clock()
        if (stamp < self._last or stamp < job.result[1] or
                not self._inner.finish(close, stamp)):
            self.disconnect()
            raise ValueError('invalid group closure')
        self._last = stamp
        self._current = None
        return job.result

    def totals(self):
        if self._current is not None:
            raise ValueError('pending group')
        return self._inner.totals() + self._misses

    def close(self):
        if not self._closed:
            self._closed = True
            self._jobs.put(None)
            self._thread.join(30)
            if self._thread.is_alive():
                raise TimeoutError('phase reader termination')
