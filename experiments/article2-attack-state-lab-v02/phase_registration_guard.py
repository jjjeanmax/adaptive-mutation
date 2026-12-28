"""Passive two-view estimator with an unresolved registration in the request prefix."""
from phase_guarded_copy import GuardedCopy
from phase_request_arrival import Call
from phase_request_handler_history import COUNT, OPEN, UNKNOWN
from phase_request_history import key
from phase_routine_poll import PollHypothesis


class RegistrationPrefix:
    """One trusted serial input per session. A tied reply cannot bind a new key."""
    def __init__(self):
        self._tick = -1
        self._opening = set()

    def before_read(self, at, q):
        if (type(at) is not int or at < 0 or at < self._tick or type(q) is not Call
                or not key(q.token) or not key(q.before)
                or type(q.method) is not str or q.method not in ('GET', 'POST')
                or type(q.kind) is not int or not 0 <= q.kind < COUNT
                or type(q.service) is not int or q.service < 0):
            raise ValueError('bad request or arrival order')
        if at != self._tick:
            self._opening.clear()
            self._tick = at
        if q.method == 'POST' and q.kind in (OPEN, UNKNOWN):
            self._opening.add(q.before)
        return q.method == 'GET' and q.before in self._opening


class _Compatible(PollHypothesis):
    def __init__(self):
        super().__init__()
        self._prefix = RegistrationPrefix()

    def predict(self, at, q, base):
        waiting = self._prefix.before_read(at, q)
        return super().predict(at, q, base) | int(waiting)


class RegistrationGuard(GuardedCopy):
    """Only veto extra exclusion of routine activity caused by a copied receipt.

    Use the original two-channel decision and failure handling. The extended
    compatibility check never establishes purpose or authorizes the operation.
    """
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._poll = _Compatible()
