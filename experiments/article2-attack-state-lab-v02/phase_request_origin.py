"""Local attribution for passive numerical work, independent of service aliases.

Each issuing context belongs to a single enrolled caller. The receiver records
an opaque request object and a separate one-use marker before the alias adapter.
Objects must remain inside this process. No model input, outcome or route is
part of the binding. Use a fresh registry per bounded study session. Retaining
used object identities costs space proportional to the number of calls.

The scheduler must enroll the correct caller and the consumer must use the
actual numerical request object's identity. If the caller is wrong at source,
or both the request and its marker are coherently replaced, this registry
cannot identify the originally intended job. A match does not prove liveness.
"""
from threading import Lock
from time import perf_counter_ns as now
from typing import NamedTuple

from phase_request_task_intake import Task, valid_job


TTL_NS = 250_000_000


class _Caller:
    """One local context. Issuing does not accept a task or service key."""

    __slots__ = ('_publish',)

    def __init__(self, publish):
        self._publish = publish

    def issue(self, request):
        return self._publish(request)


class _Entry(NamedTuple):
    task: Task
    request: object
    marker: object
    stamp: int


class Origins:
    """Independent task registry with one lock ordering issuance and receipt.

    Supplying either half of an outstanding binding consumes that binding,
    including on missing, stale or mismatched delivery. Equal clock readings
    are ordered by the critical sections. Expiry is strict at 250 ms.
    """

    def __init__(self):
        self._lock = Lock()
        self._session = None
        self._generation = {}
        self._active = {}
        self._pending = {}
        self._used = set()
        self._last = -1

    def enroll(self, task):
        if not valid_job(task):
            raise ValueError('invalid task')
        with self._lock:
            if ((self._session is not None and task.session != self._session)
                    or task.task in self._active
                    or task.generation <= self._generation.get(task.task, 0)):
                raise ValueError('wrong session, active or retired generation')
            self._session = task.session
            self._generation[task.task] = task.generation
            self._active[task.task] = task
        return _Caller(lambda request: self._issue(task, request))

    def retire(self, task):
        """Close a generation before enrolling the next one of the same task."""
        if not valid_job(task):
            return False
        with self._lock:
            if self._active.get(task.task) != task:
                return False
            del self._active[task.task]
            for entry in tuple(self._pending.values()):
                if entry.task == task:
                    self._pending.pop(entry.request, None)
                    self._pending.pop(entry.marker, None)
            return True

    def _time(self):
        stamp = now()
        if type(stamp) is not int or stamp < 0 or stamp < self._last:
            self._pending.clear()
            return None
        self._last = stamp
        return stamp

    def _issue(self, task, request):
        if type(request) is not object:
            raise ValueError('use a new request identity')
        with self._lock:
            if self._active.get(task.task) is not task:
                return None
            if request in self._used:
                raise ValueError('duplicate local identity')
            stamp = self._time()
            if stamp is None:
                return None
            marker = object()
            self._used.add(request)
            self._used.add(marker)
            entry = _Entry(task, request, marker, stamp)
            self._pending[request] = self._pending[marker] = entry
            return marker

    def consume(self, request, marker):
        """Return the originating Task once, or None without a guessed lane."""
        with self._lock:
            pending = self._pending
            first = pending.pop(request, None) if type(request) is object else None
            second = pending.pop(marker, None) if type(marker) is object else None
            if first is None or first is not second or first.request is not request:
                for entry in (first, second):
                    if entry is not None:
                        pending.pop(entry.request, None)
                        pending.pop(entry.marker, None)
                return None
            stamp = self._time()
            if stamp is None or stamp - first.stamp >= TTL_NS:
                return None
            return first.task
