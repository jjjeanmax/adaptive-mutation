"""Bind each use of a shared value to a pending consumer, including forwards.

Local single-threaded callback. The dispatcher supplies the actual demand.
The service must mediate every delivery. This cannot recall a released value.
"""
from phase_consumer472 import SharedLookup


class Delivery:
    __slots__ = ('_pending', '_op', 'early')

    def __init__(self, *demands):
        self._pending = SharedLookup(*demands)
        self._op = demands[0].op
        # The only honest scalar before a recipient has been chosen.
        self.early = self._pending.choose()

    def send(self, demand, emit):
        """Use one registration once. An exception leaves no retry implicit."""
        if demand is None or not callable(emit):
            raise ValueError('missing recipient or sink')
        mask = self._pending.choose(demand)
        if self._op == 'R' and mask == 32:
            self._pending.cancel(demand)
            return mask, False
        # Consume the registration before the callback can re-enter.
        self._pending.deliver(demand, None)
        emit(demand)
        return mask, True

    def close(self):
        for d in self._pending.answers:
            if d.live():
                self._pending.cancel(d)
