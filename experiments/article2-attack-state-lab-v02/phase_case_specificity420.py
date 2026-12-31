"""Earlier account/detector overlaps in one organization, without verdicts.

The caller supplies each alert once, even if linked to multiple cases. Equal
rows may be distinct alerts. Account identifiers are opaque integers local to
one organization. A tail category is not a probability of attack.
"""
from collections import Counter, deque
from math import comb


class Specificity:
    """Cumulative counts and a FIFO of cohorts awaiting their availability."""

    def __init__(self, lag=0, omit_period=0):
        if any(type(x) is not int or x < 0 for x in (lag, omit_period)):
            raise ValueError('invalid delay or omission period')
        self._lag, self._period = lag, omit_period
        self._last = None
        self._index = self._n = 0
        self._pending = deque()
        self._accounts = Counter()
        self._detectors = Counter()
        self._pairs = Counter()

    def before(self, second, rows):
        """One nonempty batch per occupied second, including missing accounts."""
        if type(second) is not int or self._last is not None and second <= self._last:
            raise ValueError('combine tied timestamps before observation')
        if (type(rows) is not tuple or not rows or any(
                type(row) is not tuple or len(row) != 2 or type(row[0]) is not str
                or not row[0].strip() or row[1] is not None and type(row[1]) is not int
                for row in rows)):
            raise ValueError('expected (detector, account or None) pairs')
        self._last = second
        while self._pending and self._pending[0][0] < second:
            _, eligible = self._pending.popleft()
            self._n += len(eligible)
            for pair in eligible:
                self._detectors[pair[0]] += 1
                self._accounts[pair[1]] += 1
                self._pairs[pair] += 1
        if not self._period or self._index % self._period:
            eligible = tuple(row for row in rows if row[1] is not None)
            if eligible:
                self._pending.append((second + self._lag, eligible))
        self._index += 1
        return tuple(None if account is None else
                     (self._n, self._accounts[account], self._detectors[detector],
                      self._pairs[detector, account]) for detector, account in rows)


def _tails(n, a, d, x):
    """Inclusive tail masses in units of modal probability / 2**64.

    Moving away from the mode multiplies each weight by a ratio <= 1.
    Rounding down costs less than one unit per step, so the error at
    distance k is at most k. Once a weight rounds to zero, all omitted
    weights are bounded by that distance. The total error bound covers
    either tail as well as the normalizer.
    """
    lo, hi = max(0, d+a-n), min(a, d)
    mode = (d+1)*(a+1) // (n+2)
    unit = 1 << 64
    total = unit
    lower = unit if mode <= x else 0
    upper = unit if mode >= x else 0
    error = 0
    for direction, limit in ((-1, lo), (1, hi)):
        k, weight = mode, unit
        while k != limit:
            if direction < 0:
                weight = weight*k*(n-a-d+k) // ((a-k+1)*(d-k+1))
            else:
                weight = weight*(a-k)*(d-k) // ((k+1)*(n-a-d+k+1))
            k += direction
            distance = abs(k-mode)
            error += distance
            if not weight:
                error += abs(limit-k)*distance
                break
            total += weight
            if k <= x:
                lower += weight
            if k >= x:
                upper += weight
    return lower, upper, total, error


def _exact(n, a, d, x):
    """Integer fallback for a threshold inside the rounding interval."""
    lo = max(0, a+d-n)
    weight = comb(a, lo)*comb(n-a, d-lo)
    total = comb(n, d)
    below = 0
    for k in range(lo, x):
        below += weight
        weight = weight*(a-k)*(d-k) // ((k+1)*(n-a-d+k+1))
    return below+weight, total-below, total


def strength(counts):
    """Signed 1% and 10% inclusive hypergeometric tails at fixed margins."""
    if counts is None:
        return None
    if type(counts) is not tuple or len(counts) != 4 or any(type(v) is not int for v in counts):
        raise ValueError('expected four integer counts')
    n, a, d, x = counts
    if not (0 <= a <= n and 0 <= d <= n and max(0, a+d-n) <= x <= min(a, d)):
        raise ValueError('infeasible contingency table')
    if a in (0, n) or d in (0, n):
        return 0
    # Use the smallest margin as sample size for the exact fallback.
    if min(a, n-a) < min(d, n-d):
        a, d = d, a
    sign = 1
    if d > n-d:
        d, x, sign = n-d, a-x, -1
    lower, upper, total, error = _tails(n, a, d, x)
    for scale, level in ((100, 2), (10, 1)):
        if scale*min(lower, upper) > total+error:
            continue
        if scale*(min(lower, upper)+error) > total:
            lower, upper, total = _exact(n, a, d, x)
            error = 0
        if scale*lower <= total:
            return -sign*level
        if scale*upper <= total:
            return sign*level
    return 0
