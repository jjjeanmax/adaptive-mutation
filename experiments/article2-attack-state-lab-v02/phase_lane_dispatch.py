"""Two passive estimates for a serialized dispatch lane, at entry and between calls.

One fresh instance per verified session, task generation and single-flight
lane. The dispatcher supplies local monotonic ns, never the archive truth,
client name, logical service, planned time, object or current outcome.
No operational action or assumption of safety on inactivity.
"""
from collections import deque
from statistics import median_low
from phase_lane_links import MS, UNKNOWN, category
from phase_lane_forecast import predict


class Dispatch:
    def __init__(self):
        self.items = deque()
        self.now = -1
        self.valid = True

    def _time(self, t):
        if not self.valid or type(t) is not int or t < 0 or t < self.now:
            self.valid = False
            raise ValueError('invalid clock, reset per task')
        self.now = t
        while self.items and self.items[0][0] < t - 2000 * MS:
            self.items.popleft()

    def observe(self, at, start, method, status):
        """One local event. A missing result remains missing even if a later call arrives."""
        self._time(at)
        self.valid = False
        if not (type(start) is int and 0 <= start <= at and type(method) is int
                and method in (0, 1) and type(status) is int and
                (status == -1 or status == 0 or 100 <= status <= 599)):
            raise ValueError('invalid dispatch event')
        if status == -1 and start != at:
            raise ValueError('opening must be local')
        if start >= at - 2000 * MS:
            if self.items and self.items[-1][0] == start:
                if self.items[-1][1:] != (method, -1) or status == -1:
                    raise ValueError('conflicting dispatch record')
                self.items.pop()
            elif self.items and self.items[-1][0] > start:
                raise ValueError('interleaved operations')
            self.items.append((start, method, category(status) if status >= 0 else -1))
        self.valid = True

    def vector(self, at, method=None):
        """Query only. The caller adds the opening after issuing the entry estimate."""
        self._time(at)
        if method is not None and (type(method) is not int or method not in (0, 1)):
            self.valid = False
            raise ValueError('invalid incoming method')
        if not self.items:
            return None
        seq = list(self.items)
        ages = [(at - t) // MS for t, _, _ in seq]
        gaps = [ages[i] - ages[i+1] for i in range(len(ages)-1)]
        cadence = [g for g in gaps if g >= 25][-8:]
        pace = median_low(cadence) if cadence else 0
        out = [ages[-1], pace, (10*ages[-1]) // pace if pace else -1,
               len(cadence), len(seq)]
        for window in (50, 200, 600, 2000):
            local = [(m, s) for a, (_, m, s) in zip(ages, seq) if a <= window]
            out.extend((len(local), sum(m for m, _ in local),
                        sum(a[0] != b[0] for a, b in zip(local, local[1:]))))
            out.extend(sum(s == k for _, s in local) for k in (-1, 0, 1, 2, 3))
        for i in range(1, 11):
            if i <= len(seq):
                out.extend((*seq[-i][1:], gaps[-i] if i <= len(gaps) else -1))
            else:
                out.extend((-1, -1, -1))
        if method is not None:
            out.append(method)
        return out

    def decide(self, at, models, method=None, *, bound):
        if bound is not True:
            self.valid = False
            return UNKNOWN, 0
        return predict(models[int(method is None)], self.vector(at, method))
