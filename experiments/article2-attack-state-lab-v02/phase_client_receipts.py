"""Session-local, serial dispatcher with optional client-only receipts.

Lifecycle is the responsibility of the caller. Replace on any generation
or binding change. Times in ns are from a single monotonic source.
"""
from collections import deque
from statistics import median_low

from phase_lane_links import MS, category, check
from phase_lane_forecast import predict


class ReceiptHistory:
    def __init__(self):
        self.items = deque()
        self.now = -1
        self.last = -1
        self.completed = -1
        self.valid = True

    def _time(self, at):
        check(self.valid)
        self.valid = False
        check(type(at) is int and at >= max(0, self.now))
        self.now = at
        while self.items and self.items[0][0] < at - 2000 * MS:
            self.items.popleft()

    def returned(self, at, start, status):
        """The method can come only from an earlier locally recorded opening."""
        self._time(at)
        check(type(start) is int and 0 <= start < at and start >= self.last and start > self.completed)
        check(type(status) is int and (status == 0 or 100 <= status <= 599))
        method = -1
        if start == self.last:
            if self.items and self.items[-1][0] == start:
                _, method, result, _ = self.items.pop()
                check(result == -1)
            else:
                check(start < at - 2000 * MS)
        self.last = start
        self.completed = at
        if start >= at - 2000 * MS:
            self.items.append((start, method, category(status), at))
        self.valid = True

    def enter(self, at, method, *, retain=True, methods=True):
        """Vector at entry before the call changes history. No future result."""
        self._time(at)
        check(type(method) is int and method in (0, 1))
        check(type(retain) is bool and type(methods) is bool and at > max(self.last, self.completed))
        check(not self.items or self.items[-1][3] < at)
        result = self._vector(at, method, methods)
        if retain:
            self.last = at
            self.items.append((at, method, -1, -1))
        self.valid = True
        return result

    def _vector(self, at, method, methods):
        if not self.items:
            return None
        row = list(self.items)
        ages = [(at - t) // MS for t, _, _, _ in row]
        ends = [(at - f) // MS if f >= 0 else -1 for _, _, _, f in row]
        gaps = [a - b for a, b in zip(ages, ages[1:])]
        idle = [((row[j+1][0] - x[3]) // MS if x[3] >= 0 else -1)
                for j, x in enumerate(row[:-1])]
        cadence = [v for v in gaps if v >= 25][-8:]
        pace = median_low(cadence) if cadence else 0
        out = [ages[-1], ends[-1], pace, len(cadence), len(row), method]
        for window in (50, 200, 600, 2000):
            local = [(m, k) for a, (_, m, k, _) in zip(ages, row) if a <= window]
            out.append(len(local))
            out.extend(sum(k == v for _, k in local) for v in (-1, 0, 1, 2, 3))
            if methods:
                out.extend(sum(m == v for m, _ in local) for v in (-1, 1))
        for i in range(1, 11):
            if i <= len(row):
                _, m, k, _ = row[-i]
                out.extend((k, ends[-i], gaps[-i] if i <= len(gaps) else -1,
                            idle[-i] if i <= len(idle) else -1))
                if methods:
                    out.append(m)
            else:
                out.extend([-2] * (4 + int(methods)))
        return out

    def decide(self, model, at, method, *, bound, retain=True, methods=True):
        if bound is not True:
            self.valid = False
            return 6, 0
        features = self.enter(at, method, retain=retain, methods=methods)
        return predict(model, features)
