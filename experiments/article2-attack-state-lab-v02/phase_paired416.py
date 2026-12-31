"""Passive two-caller prediction. An optional refinement of 413B ties.

A row contains only information available at issue. A return updates the
compatible histories regardless of which caller (if any) was predicted.
Use relative times only if the two streams share an ordered time base.
"""
from collections import deque
from statistics import median_low, median_high

from phase_line_completion413 import Completion
from phase_line_family413 import Tracker, variants

SCALE = 10**9
THRESHOLD = 9*SCALE//10  # twice the distance from 1/2
EXTRA = ('relative', 'order', 'both416', 'guard416', 'loose')


class Trail(Tracker):
    def __init__(self, graphs):
        super().__init__(graphs)
        self.symbols = deque(maxlen=3)
        self.intervals = deque(maxlen=16)
        self.last = None
        self.run = 0

    def finish(self, options):
        agreed = super().finish(options)
        # One bit per operation and outcome. Missing codes admit both.
        ok = fail = 0
        for op, code in options:
            if code in (None, 200):
                ok |= 1 << op
            if code != 200:
                fail |= 1 << op
        symbol = ok, fail
        same = self.symbols and self.symbols[0] == symbol
        self.run = (min(self.run+1, 3) if same else 1) if agreed else 0
        self.symbols.appendleft(symbol)
        return agreed

    def mark(self, t):
        if self.last is not None:
            if t <= self.last:
                raise ValueError('increasing return times required')
            self.intervals.append(t - self.last)
        self.last = t

    def features(self, op):
        cols = [self.run]
        for ok, fail in (*self.symbols, *((0, 0),)*(3-len(self.symbols))):
            cols.extend((ok, fail, int(bool((ok | fail) & (1 << op)))))
        return tuple(cols)

    def age(self, t):
        if self.last is None:
            return None, -1
        age = t - self.last
        if age < 0:
            raise ValueError('future completion')
        if not self.intervals:
            return age, -1
        twice = median_low(self.intervals) + median_high(self.intervals)
        return age, 2*age/(2*age+twice)


def features(profiles, order, t, op):
    past = [p.features(op) for p in profiles]
    times = [p.age(t) for p in profiles]
    for lane in (0, 1):
        (a, u), (b, v) = times[::1-2*lane]
        share = a/(a+b) if a is not None and b is not None and a+b else -1
        recent = tuple(1 if i == lane else -1 for i in order)
        yield ((op,) + past[lane] + past[1-lane] + recent +
               (0,)*(4-len(recent)) + (share, u, v))


class Pair(Completion):
    def __init__(self, kernel, graphs, *, timed):
        super().__init__(kernel, timed=timed)
        self.profiles = Trail(graphs), Trail(graphs)
        self.order = deque(maxlen=4)

    def finish_at(self, tick, stamp, lane, status, **measurements):
        self.returned(tick, lane, status, **measurements)
        self.profiles[lane].mark(stamp)
        self.order.appendleft(lane)

    def start_at(self, tick, stamp, method, operation):
        v = self.issue_at(tick, method, operation)
        op = self.proposals[0]
        fixed, _, agree, _ = variants(v.joint, v.local, op, self.profiles)
        return ((v.joint, fixed, agree), tuple(map(bool, v.support)),
                tuple(features(self.profiles, self.order, stamp, op)))


def contrast(left, right):
    if not (0 <= left <= 1 and 0 <= right <= 1):
        raise ValueError('invalid probability')
    return round((float(left) - float(right))*SCALE)


def refine(pair, votes, threshold=THRESHOLD):
    if not all(pair) or not votes:
        return pair
    if min(votes) > threshold:
        return pair[0], 0
    if max(votes) < -threshold:
        return 0, pair[1]
    return pair


def decisions(pair, scores):
    order, relative = scores[:2], scores[2:]
    if len(scores) != 4 or any(abs(z) > SCALE for z in scores):
        raise ValueError('two independent votes per feature set required')
    main = refine(pair, relative)
    guard = pair if (pair[0] | pair[1]) & 1 and not (main[0] | main[1]) & 1 else main
    probs = tuple((2*SCALE+sum(v))/(4*SCALE) for v in (order, relative))
    return (main, refine(pair, order), refine(pair, scores), guard,
            refine(pair, relative, 0)), probs
