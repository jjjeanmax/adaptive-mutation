"""Advisory login hypotheses from earlier origins only. No authorization.

Instantiate separately for each verified (host, principal, credential scope).
Timestamps are integer microseconds. A hypothesis refers to this login only,
never to the following session, task, intent, or autonomous activity.
"""
from collections import deque
from typing import NamedTuple

ROUTINE, ACCESS, BOTH = 1, 4, 5
HOUR = 3600_000_000


class LoginHypotheses(NamedTuple):
    routine: int
    novelty: int
    including_first: int
    retained: int


class Origins:
    """Ordered batches. Origins are opaque handles for equality, not network addresses."""
    def __init__(self, *, history_lag=0):
        if type(history_lag) is not int or history_lag < 0:
            raise ValueError("invalid lag")
        self.lag = history_lag
        self.last = None
        self.pending = deque()
        self.seen = {}
        self.primary = None
        self.unresolved = False

    def _accept(self, t, origins):
        for origin in origins:
            if origin is not None:
                first, n = self.seen.get(origin, (t,0))
                self.seen[origin] = first, n+1
        if self.primary is None and not self.unresolved:
            if len(self.seen) > 1:
                self.unresolved = True
            elif self.seen:
                only = next(iter(self.seen))
                if self.seen[only][1] >= 2:
                    self.primary = only

    def _predict(self, t, origin):
        if origin is None:
            return LoginHypotheses(ROUTINE, BOTH, BOTH, BOTH)
        fresh = ACCESS if origin not in self.seen else ROUTINE
        retained = BOTH
        if self.primary is not None:
            if self.primary is origin:
                retained = ROUTINE
            elif origin not in self.seen or t - self.seen[origin][0] <= HOUR:
                retained = ACCESS
        return LoginHypotheses(ROUTINE, fresh if self.seen else BOTH, fresh, retained)

    def issue(self, t, origins):
        if type(t) is not int or t<0 or (self.last is not None and t<=self.last):
            raise ValueError("one batch per distinct time")
        origins = tuple(origins)
        if not origins or any(v is not None and type(v) is not object for v in origins):
            raise ValueError("use a shared opaque handle or None")
        self.last = t
        while self.pending and self.pending[0][0]+self.lag < t:
            self._accept(*self.pending.popleft())
        out = tuple(self._predict(t, v) for v in origins)
        self.pending.append((t, origins))
        return out
