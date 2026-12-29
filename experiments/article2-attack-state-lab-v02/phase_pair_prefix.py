"""Passive two-lane check, scoped to a single verified task pair and generation.

A shared successful response can restore uncertainty. It never authenticates
a task or creates a singleton. Keys are local opaque integer equivalence
classes. A dispatcher must replace the tracker on a generation change.
"""

from typing import NamedTuple


class Prefix(NamedTuple):
    own: bool
    both: bool
    shared: bool

    def mask(self, code):
        if type(code) is not int or not 0 <= code <= 6:
            raise ValueError("invalid code")
        if code == 6:
            return 63
        return 3 if code == 1 and self.shared else 1 << code


class PairPrefix:
    def __init__(self):
        self._clock = -1
        self._count = [0, 0]
        self._first = [None, None]
        self._end = [None, None]
        self._invalid = False

    def _time(self, at, lane, method):
        if self._invalid:
            raise ValueError("reset both lanes")
        self._invalid = True
        if not (type(at) is int and at >= max(0, self._clock)
                and type(lane) is int and lane in (0, 1)
                and type(method) is int and method in (0, 1)):
            raise ValueError("bad event")
        self._clock = at

    def enter(self, at, lane, method, key, *, recorded=True):
        """Called before dispatch. A missing opening must not enter later history."""
        self._time(at, lane, method)
        if (type(recorded) is not bool
                or (key is not None and (type(key) is not int or key < 0))):
            raise ValueError("bad opening")
        peer = 1 - lane
        valid = [end is not None and end < at for end in self._end]
        own = method == 0 and self._count[lane] == 1 and valid[lane]
        both = own and valid[peer]
        shared = (both and self._first[lane][2] is not None
                  and self._first[lane][2] == self._first[peer][2])
        if recorded:
            if self._count[lane] == 0:
                self._first[lane] = (at, method, key)
            self._count[lane] = min(2, self._count[lane] + 1)
        self._invalid = False
        return Prefix(own, both, shared)

    def returned(self, at, lane, method, start, status):
        """Only delivered returns with an opening known to this generation."""
        self._time(at, lane, method)
        first = self._first[lane]
        if (type(start) is not int or not 0 <= start < at or first is None
                or start < first[0] or type(status) is not int
                or (status != 0 and not 100 <= status <= 599)):
            raise ValueError("bad return")
        if start == first[0]:
            if method != first[1] or self._count[lane] != 1 or self._end[lane] is not None:
                raise ValueError("bad first response")
            self._end[lane] = at if method == 0 and status == 200 else float("inf")
        self._invalid = False
