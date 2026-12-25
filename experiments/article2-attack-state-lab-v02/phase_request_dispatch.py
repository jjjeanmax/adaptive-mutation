"""One-shot phase estimates at dispatch. One local, serialized caller.

The dispatcher registers the observed batch before submitting work. The
consumer reads its own request handle after submission. A result refers to
the admitted request only. No claim that work has begun, no remote liveness,
and no action. The service never waits for this object.
"""
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, query_ok, Query
from phase_request_routed import Receiver


class Submission(NamedTuple):
    token: object
    query: Query
    service: int
    opened: int


class Observation(NamedTuple):
    mask: int = ALL
    issued: int | None = None
    received: int | None = None
    applied: int | None = None


class Dispatch:
    """Bind admission, submission and local consumption, once per attempt.

    token is a fresh object supplied by the dispatcher. The caller must
    serialize retirements with consumption. Reject a stale handle even if
    identifiers, service and time would otherwise match.
    """
    def __init__(self, model, extra):
        self._source = Receiver(model, extra, prepared=True)
        self._pending = {}
        self._active = {}
        self._version = None

    def close(self):
        self._pending.clear()
        self._active.clear()
        self._version = None
        return self._source.close()

    def register(self, tick, calls):
        self._version = self._source.register(tick, calls)
        if self._version is None:
            self.close()
            return None
        self._pending = {q.request: (q, service, object()) for q, service in calls}
        return self._version

    def token(self, version, request):
        if (version is self._version and version is not None
                and type(request) is str and request in self._pending):
            return self._pending[request][2]
        return None

    def observe(self, version, current, *, submitted):
        if (submitted is not True or version is None or self._version is not version
                or type(current) is not Submission or not query_ok(current.query)
                or type(current.service) is not int or type(current.opened) is not int
                or not 0 <= current.opened <= perf_counter_ns()):
            self.close()
            return Observation()
        q, service = current.query, current.service
        handle = self._pending.pop(q.request, None)
        if (handle is None or handle[2] is not current.token or
                handle[0] != q or handle[1] != service):
            self.close()
            return Observation()
        # Live here refers to the admitted dispatcher invocation only.
        value = self._source.take(version, q, service, live=True)
        issued = perf_counter_ns()
        payload = (handle[2], handle[0], handle[1], value)
        received = perf_counter_ns()
        if (payload[0] is not current.token or payload[1] != current.query
                or payload[2] != current.service or self._version is not version
                or type(value) is not int or not 1 <= value <= ALL):
            self.close()
            return Observation()
        self._active[q.request] = payload
        applied = perf_counter_ns()
        if not current.opened <= issued <= received <= applied < current.opened + LIMIT:
            del self._active[q.request]
            return Observation(ALL, issued, received, applied)
        return Observation(value, issued, received, applied)

    def finish(self, version, completions, *, complete):
        if self._pending or version is None or version is not self._version:
            return self.close()
        self._active.clear()
        self._version = None
        return self._source.finish(version, completions, complete=complete)
