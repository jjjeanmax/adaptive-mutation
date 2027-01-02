"""Retire one subscription on terminal notices from a fixed, closed set of writers."""
from threading import Lock
from time import perf_counter_ns


class CommitEnd:
    """One opaque ticket per single-use writer. No phase label is inferred.

    The caller owns the registration and the channels. "commit" means that the
    writer has irrevocably done its only write. "cancel" means it can never
    write, not just that somebody requested cancellation.
    """
    def __init__(self, owner, sibling, clock=perf_counter_ns):
        if owner is None or sibling is None or owner is sibling:
            raise ValueError('distinct subscriptions required')
        self.owner = owner
        self.sibling = sibling
        self.live = {owner, sibling}
        self.stamp = None
        self._closed = False
        self._pending = set()
        self._clock = clock
        self._lock = Lock()

    def register(self, owner):
        with self._lock:
            if owner is not self.owner or self._closed:
                raise ValueError('registration not allowed')
            token = object()
            self._pending.add(token)
            return token

    def close(self, owner):
        with self._lock:
            if owner is not self.owner or self._closed:
                raise ValueError('wrong closure')
            self._closed = True
            self._check()

    def confirm(self, owner, token, status):
        with self._lock:
            if (owner is not self.owner or token not in self._pending
                    or status not in ('commit', 'cancel')):
                return False
            self._pending.remove(token)
            self._check()
            return True

    def _check(self):
        if self._closed and not self._pending:
            self.live.remove(self.owner)
            self.stamp = self._clock()
