"""Passive two-caller inference using a within-session empirical renewal rate.

Clock data only choose between forecasts already issued for possible callers.
The model sees no time, duration, current status, true origin or future return.
"""
from collections import deque
from typing import NamedTuple

from phase_request_anonymous import _fork
from phase_request_prefix_odds import PrefixOdds, winner


class Decision(NamedTuple):
    mask: int
    lane: int | None


def rate(samples, elapsed):
    """Integer numerator and denominator, in inverse input clock units."""
    if len(samples) < 8 or elapsed <= 0:
        return None
    distances = sorted(abs(x - elapsed) for x in samples)
    radius = distances[3]
    if radius == 0:
        return None
    width = radius + min(elapsed, radius)
    count = sum(x <= radius for x in distances)
    risk = 1 + sum(x >= elapsed for x in samples)
    return count, width * risk


def choose(rates, odds):
    """Require the same strict winner in both training populations."""
    voters = set()
    for source in odds:
        products = tuple((num * n, den * d) for (num, den), (n, d)
                         in zip(rates, source, strict=True))
        voters.add(winner(products, 19))
    return next(iter(voters)) if len(voters) == 1 else None


class Renewal(PrefixOdds):
    def __init__(self, model, sources, size=2):
        super().__init__(model, sources, size)
        self.samples = [deque(maxlen=128) for _ in self.base]
        self.last = [None] * size
        self.last_op = [None] * size
        self.starts = []
        self.returns = [[] for _ in self.base]
        self.clock = -1

    def _time(self, stamp):
        if type(stamp) is not int or stamp < 0 or stamp < self.clock:
            raise ValueError("nonnegative monotonic timestamp required")

    def issue(self, verb, op):
        raise ValueError("use issue_at")

    def returned(self, lane, status):
        raise ValueError("use returned_at")

    def returned_at(self, stamp, lane, status):
        self._time(stamp)
        if type(lane) is not int or not 0 <= lane < len(self.base):
            raise ValueError("unknown return channel")
        self.returns[lane].append(stamp)
        try:
            super().returned(lane, status)
        except ValueError:
            self.returns[lane].pop()
            raise
        self.clock = stamp

    def _commit(self):
        for lane in range(len(self.base)):
            columns = zip(*(h[lane] for _, h in self.paths), strict=True)
            for column, end in zip(columns, self.returns[lane], strict=True):
                ids = set(column)
                prior = self.last[lane]
                if len(ids) == 1 and prior is not None:
                    start = self.starts[column[0]]
                    if start > prior:
                        self.samples[lane].append((prior, start, self.last_op[lane]))
                kinds = {(self.block[i][1], self.block[i][2] == 200) for i in ids}
                self.last_op[lane] = next(iter(kinds)) if len(kinds) == 1 else None
                self.last[lane] = end
            self.returns[lane].clear()
        self.starts.clear()
        super()._commit()

    def issue_at(self, stamp, verb, op, *, units=(1,)):
        """Return strict 365B, then time, product and conditional product per unit."""
        self._time(stamp)
        if not units or any(type(u) is not int or u <= 0 for u in units):
            raise ValueError("invalid clock unit")
        source = super().issue(verb, op)
        self.starts.append(stamp)
        self.clock = stamp
        control = Decision(source.strict, source.strict_lane)
        if self.block or len(self.base) != 2 or any(t is None for t in self.last):
            return (control,) * (1 + 3*len(units))
        masks = [_fork(stream).issue(n, verb, op) for stream,n
                 in zip(self.base, self.numbers, strict=True)]
        odds = [tuple(src.estimate(h, op) for h in self.suffix) for src in self.sources]

        def selected(i):
            return Decision(source.all_lanes if i is None else masks[i], i)

        result = [control]
        for u in units:
            current = [stamp//u - t//u for t in self.last]
            # Stored endpoints are quantized separately for each projection, so that
            # floor(t_end/u)-floor(t_start/u) is used, not floor(gap/u).
            all_rates = []
            given = []
            for lane, d in enumerate(current):
                durations = [(end//u - start//u, k) for start,end,k in self.samples[lane]
                             if end//u > start//u]
                all_rates.append(rate([t for t,_ in durations], d))
                given.append(rate([t for t,k in durations
                                   if k is not None and k==self.last_op[lane]], d))
            if None in all_rates:
                result.extend([control]*3)
                continue
            joint = selected(choose(all_rates, odds))
            result.extend((selected(winner(all_rates,19)),joint,
                           joint if None in given else selected(choose(given,odds))))
        return tuple(result)
