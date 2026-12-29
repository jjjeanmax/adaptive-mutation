"""Case evidence available before a deadline. Requires ordered event time, not incident IDs."""
from bisect import bisect_right
from collections import defaultdict


def continuation(streams, organization, objects, start, deadline, drop_first=False):
    """First later batch across the original objects, with optional loss of a whole tick.

    Each indexed (tenant, (type, object)) stream is sorted by (time, six-field signal).
    The index may be built from unordered archives. Neither a tie at start nor a record
    at the deadline is available. Looking at the time bound must not admit future fields.
    """
    if deadline <= start:
        raise ValueError('deadline must follow observation')
    matches = set()
    for _ in range(1 + int(drop_first)):
        best = deadline
        matches.clear()
        for obj in objects:
            events = streams.get((organization, obj), ())
            i = bisect_right(events, start, key=lambda e: e[0])
            while i < len(events):
                when = events[i][0]
                if when > best or when >= deadline:
                    break
                if when < best:
                    matches.clear()
                    best = when
                matches.add((obj, events[i][1]))
                i += 1
        if not matches:
            return None, ()
        start = best
    return best, tuple(sorted(matches))


def change(signal, batch):
    """Code 0 (repetition) differs from no evidence. Roles compared within entity type."""
    if not batch:
        return None
    now = {f for _, f in batch}
    return (int(bool({f[0] for f in now} - {f[0] for f in signal})) +
            2 * bool({f[1] for f in now} - {f[1] for f in signal}) +
            4 * bool({f[4:] for f in now} - {f[4:] for f in signal}) +
            8 * bool(now.difference(signal)))


class ContinuationRisk:
    """Reference counts. No calendar time, pseudonyms, or target labels in a cell."""
    def __init__(self):
        self.base = defaultdict(lambda: [0, 0])
        self.by_change = defaultdict(lambda: [0, 0])

    def add(self, signal, profile, positive, ready, query):
        if ready >= query:
            raise ValueError('reference not available at forecast origin')
        self.base[signal][int(positive)] += 1
        if profile is not None:
            self.by_change[signal, profile][int(positive)] += 1

    def forecast(self, signal, profile):
        no, yes = self.base.get(signal, (0, 0))
        h, n = yes + 1, no + yes + 2
        if profile is None:
            return h, n
        a, b = self.by_change.get((signal, profile), (0, 0))
        return b * n + 10 * h, (a + b + 10) * n
