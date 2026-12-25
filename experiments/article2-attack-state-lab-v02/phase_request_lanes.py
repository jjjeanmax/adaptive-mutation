"""Two conditional phase readouts for passive observation of a bound pair.

Neither the presence of a regular pattern nor a client slot proves intent.
Use a fresh instance when the pair of client sources changes. No enforcement.
"""
from typing import NamedTuple

from phase_request_summary import valid
from phase_request_wake import MS, UNKNOWN

HORIZONS = (250*MS, 2_000*MS)
NAMES = ('stream', 'recent', 'persistent')
ALL = (1 << UNKNOWN) - 1


class Answer(NamedTuple):
    phase: int
    expires: int


def select(pair, lane, now):
    """Bit mask of remaining phases. None asks for both possible clients."""
    if (type(now) is not int or now < 0 or type(pair) is not tuple or len(pair) != 2 or
            (lane is not None and (type(lane) is not int or lane not in (0, 1)))):
        return ALL
    result = 0
    for i, point in enumerate(pair):
        if lane is not None and i != lane:
            continue
        if (type(point) is not Answer or type(point.phase) is not int or
                point.phase not in range(UNKNOWN) or type(point.expires) is not int or
                now >= point.expires):
            return ALL
        result |= 1 << point.phase
    return result


def local(stream, role, now):
    """Conditional projection using an estimated traffic class from the service.

    The value 2 denotes unknown. A missing event cannot be scored by this path.
    """
    if (type(role) is not int or role not in (0, 1, 2) or
            type(now) is not int or now < 0):
        return ALL
    phase = select((stream, stream), None, now)
    if role == 0:
        return 1
    if role == 1:
        return phase
    return phase | 1


class LaneEstimator:
    """Track only positive evidence from completed, previously delivered groups."""
    def __init__(self):
        self.last = -1
        self.cut = -1
        self.last_prefix = None
        self.until = [[0, 0] for _ in HORIZONS]
        self.valid = True

    def _time(self, t):
        if not self.valid or type(t) is not int or t < self.last:
            self.valid = False
            return False
        self.last = t
        return True

    def publish(self, t, prefixes):
        if not self._time(t):
            return
        if prefixes is None:
            self.until = [[0, 0] for _ in HORIZONS]
            return
        if not (type(prefixes) is tuple and len(prefixes) == 2 and
                all(valid(p, t) for p in prefixes) and
                self.cut < prefixes[0].through == prefixes[1].through):
            self.valid = False
            return
        for lane, p in enumerate(prefixes):
            if self.last_prefix is not None:
                old = self.last_prefix[lane]
                if (p.count < old.count or
                        (p.count == old.count and (p.last != old.last or
                                                  (p.triple and not old.triple))) or
                        (p.count > old.count and p.last < old.through)):
                    self.valid = False
                    return
            if p.triple:
                for ttl, ends in zip(HORIZONS, self.until):
                    ends[lane] = p.last + ttl
        self.cut = prefixes[0].through
        self.last_prefix = prefixes

    def forecast(self, t, stream):
        empty = Answer(UNKNOWN, 0)
        if not (self._time(t) and type(stream) is Answer and
                type(stream.phase) is int and stream.phase in range(UNKNOWN+1) and
                type(stream.expires) is int and stream.expires >= 0):
            return ((empty, empty),)*len(NAMES)
        base = stream if t < stream.expires and stream.phase != UNKNOWN else empty
        pairs = [(base, base)]
        for ends in self.until:
            pair = []
            for deadline in ends:
                deadline = min(deadline, self.cut + 250*MS)
                # The routine mark is local. No inference from the neighbour's silence.
                if t < deadline:
                    pair.append(Answer(0, deadline))
                else:
                    pair.append(base)
            pairs.append(tuple(pair))
        return tuple(pairs)
