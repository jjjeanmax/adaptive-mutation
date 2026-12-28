"""One additional explanation of passive reads. Compatibility never grants q0."""
from phase_request_arrival import Call, Result
from phase_request_handler_history import CATALOG, DESCRIBE, UNKNOWN
from phase_request_history import key
from phase_request_two_lines import ALL


class PollHypothesis:
    """One finite complete session, two serial lanes, no binding reuse.

    The base estimator authenticates calls and lane continuity. A new tick is
    the only point at which a completed result becomes visible. Do not retain
    an interpretation on a new binding after a rotation. No duration threshold.
    """
    def __init__(self):
        self._active = {}
        self._closed = []
        self._pending = None
        self._time = -1
        self._retired = set()

    def predict(self, at, q, base):
        if (type(at) is not int or at < 0 or at < self._time or self._pending is not None
                or type(q) is not Call or not key(q.token) or not key(q.before)
                or type(q.service) is not int or q.service < 0 or type(q.kind) is not int
                or type(base) is not int or not 1 <= base <= ALL):
            raise ValueError('invalid intake')
        if at > self._time:
            for call,after in self._closed:
                if call.before != after:
                    self._retired.add(call.before)
                    self._active.pop(call.before,None)
                    self._active[after] = None
                elif self._active.get(after, ()) is not None:
                    self._active[after] = self._advance(call)
            self._closed.clear()
            self._time = at
        if q.before in self._retired:
            raise ValueError('retired binding')
        self._pending = q
        return base | int(self._advance(q) is not None)

    def _advance(self, q):
        resources = self._active.get(q.before, frozenset())
        if (resources is None or q.method != 'GET'
                or q.kind not in (UNKNOWN, DESCRIBE, CATALOG)):
            return None
        extended = resources | {q.service}
        return extended if len(extended) <= 2 else None

    def close(self, result):
        q = self._pending
        if (q is None or type(result) is not Result or result.token != q.token
                or not key(result.after)):
            raise ValueError('unmatched closure')
        self._closed.append((q,result.after))
        self._pending = None
