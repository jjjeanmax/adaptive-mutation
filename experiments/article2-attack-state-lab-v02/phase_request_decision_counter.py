"""Passive per-request accounting without waiting for a work result.

The counter is scoped to one ordered source and one consumer. A binding is
the non-reused dispatch serial plus its position in that source. This type
does not determine the purpose of an operation and cannot authorize actions.
"""
from time import perf_counter_ns

ALL = 63
LIMIT = 250_000_000


class DecisionCounter:
    """Apply at most one observation to each consecutive dispatch.

    One event loop owns this object. Independently ordered streams need
    separate instances. The dispatch authority supplies the expected binding.
    """

    def __init__(self, previous=0, clock=perf_counter_ns):
        if type(previous) is not int or previous < 0:
            raise ValueError("invalid serial")
        self._serial = previous
        self._pos = 0
        self._clock = clock
        self._counts = [0] * (ALL + 1)
        self._last = -1

    def record(self, serial, pos, start, mask, issued):
        """Refuse foreign, duplicate, reordered or future observations.

        Expiry counts as the full set. Measure completion *after* the
        increment. A later scorer must also check this stamp against the
        independent work deadline, even when the start-of-write check held.
        """
        if (type(serial) is not int or serial != self._serial + 1
                or type(pos) is not int or pos != self._pos + 1
                or type(mask) is not int or not 1 <= mask <= ALL
                or type(start) is not int or type(issued) is not int
                or start < 0 or start < self._last or issued < start):
            raise ValueError("invalid binding, mask or source time")
        applied = self._clock()
        if issued > applied:
            raise ValueError("future observation")
        chosen = mask if applied - start < LIMIT else ALL
        self._counts[chosen] += 1
        self._serial, self._pos = serial, pos
        self._last = end = self._clock()
        if end < applied:
            raise RuntimeError("non-monotonic clock")
        return chosen, applied, end

    @property
    def totals(self):
        return tuple(self._counts)
