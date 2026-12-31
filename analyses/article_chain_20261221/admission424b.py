"""One local work item, possibly reassigned before pickup. No authority to act."""
from threading import Lock
from time import perf_counter_ns


class Ticket:
    """A one-shot mailbox for already computed masks.

    The producer supplies a fresh attempt object for each assignment. Keep
    the objects alive for this ticket's lifetime so an identity cannot be
    recycled. No prediction or wait for a prediction runs under the lock.
    """

    def __init__(self):
        self._lock = Lock()
        self._bindings = {}
        self._current = None
        self._result = None
        self._closed = False

    def assign(self, attempt, owner):
        with self._lock:
            if self._closed or attempt is None or owner is None or id(attempt) in self._bindings:
                raise ValueError('expected an open ticket, fresh attempt and owner')
            self._current = self._bindings[id(attempt)] = (attempt, owner)
            self._result = None

    def cancel(self):
        with self._lock:
            self._current = self._result = None

    def receive(self, attempt, owner, mask):
        """Publish the first valid result of the current assignment only."""
        with self._lock:
            if (self._current is None or self._current[0] is not attempt
                    or self._current[1] is not owner or self._result is not None
                    or type(mask) is not int or not 1 <= mask <= 63):
                return False
            self._result = (mask, perf_counter_ns())
            return True

    def take(self, attempt, owner):
        """Pick up immediately. A stale attempt cannot retire its replacement."""
        with self._lock:
            if self._current is None or self._current[0] is not attempt:
                return None
            # The current attempt has reached pickup, even if the owner
            # disagrees or no estimate arrived. Never backfill that decision.
            result = self._result if self._current[1] is owner else None
            self._current = self._result = None
            self._closed = True
            return result
