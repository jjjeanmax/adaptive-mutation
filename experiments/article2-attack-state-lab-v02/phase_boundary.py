"""Check the currency of a passive phase response on two anonymous return streams.

One Boundary per trusted scope. A return gap is usable only with a delivered
snapshot. A missing part must never advance that stream's watermark.
"""
from statistics import median
from math import isfinite

from phase_dual import DELAY, UNKNOWN, MS, STEP, FIRST, LAST, require
from phase_return_snapshot import validate_part

NAMES = ('boundary', 'pause_only', 'expiry_only')
LINK = 25*MS
BREAK = 250*MS
WINDOW = 6_000*MS
CAP = 96


class Lane:
    def __init__(self):
        self.old = None
        self.groups = []

    def advance(self, item, end):
        if item is None:
            return
        current = validate_part(item, end, self.old)
        require(current is not None)
        count, tail, _ = current
        delta = count - (self.old[0] if self.old else 0)
        self.old = current
        if delta > len(tail):
            self.groups.clear()
        for stamp, status in tail[len(tail)-min(len(tail), delta):]:
            if self.groups and stamp - self.groups[-1][1] > BREAK:
                self.groups.clear()
            if self.groups and stamp - self.groups[-1][1] < LINK:
                start, _, size, _ = self.groups[-1]
                self.groups[-1] = (start, stamp, min(size+1, 3), status)
            else:
                self.groups.append((stamp, stamp, 1, status))
        self.groups = [v for v in self.groups[-CAP:] if end-v[1] <= WINDOW]

    def run(self):
        # Discard the most recent burst of three or more and earlier groups.
        pos = len(self.groups)
        while pos and self.groups[pos-1][2] <= 2:
            pos -= 1
        return self.groups[pos:]


def rate(groups):
    gaps = [b[0]-a[1] for a, b in zip(groups, groups[1:])]
    return int(median(gaps[-7:])) if gaps else 0


def backed(other, last, end):
    return any(size == 3 and stamp > last and end-stamp <= 250*MS
               for _, stamp, size, _ in other[-4:])


def evidence(groups, other, end, fresh, recent):
    """Return two independent flags. Never translate a pause into an incident."""
    if len(groups) < 4:
        return False, False
    last = groups[-1][1]
    age = end-last
    typical = rate(groups)
    success = all(v[3] == 200 for v in groups[-4:])
    singles = all(v[2] == 1 for v in groups[-4:])
    steady = singles and success and all(25*MS <= b[0]-a[1] <= 200*MS
                                        for a, b in zip(groups[-4:], groups[-3:]))
    # The second source must still be producing a distinct burst pattern.
    supported = backed(other, last, end)
    early = (recent == 3 and steady and age >= 150*MS
             and 2*age > groups[-1][1]-groups[-4][1])
    quiet = age >= max(200*MS, 2*typical)
    ordinary = (age <= 750*MS and supported and (early or quiet)
                and (fresh == UNKNOWN or fresh == recent and fresh != 0))
    late_pair = (fresh in (1, 4) and fresh == recent and len(groups) >= 16
                 and sum(v[2] == 2 for v in groups[-12:]) >= 9 and age >= 40*MS)
    # Repeated denials followed by an accepted result, or a new adjacent pair
    # after regular isolated successes. Neither reveals the next phase.
    changed = (fresh == recent and age < STEP and (
        (fresh == 2 and groups[-1][3] == 200 and
         all(v[3] in (401, 403) for v in groups[-4:-1])) or
        (fresh == 3 and groups[-1][2] == 2 and success and
         all(v[2] == 1 for v in groups[-4:-1]))))
    expired = (fresh not in (0, UNKNOWN) and
               (late_pair or changed or supported and age >= max(160*MS, 3*typical//2)))
    return ordinary, expired


class Boundary:
    def __init__(self):
        self.lanes = [Lane(), Lane()]
        self.previous = FIRST-1
        self.recent = UNKNOWN
        self.at = -10
        self.valid = True

    def step(self, tick, events, frame, fresh, observed):
        require(type(tick) is int and self.previous+1 == tick <= LAST
                and type(observed) is bool and type(fresh) is int and fresh in range(7))
        begin = 0 if self.previous < FIRST else self.previous/20
        self.previous = tick
        end = tick*STEP - DELAY
        for e in events:
            at, sent = e['received_s'], e['occurred_s']
            require(all(type(v) in (float, int) and isfinite(v) for v in (at, sent))
                    and 0 <= sent <= at and begin <= at < tick/20)
            begin = at
        if self.valid and frame is not None:
            try:
                require(type(frame) is dict and set(frame) == {'until', 'parts'}
                        and type(frame['until']) is int and frame['until'] == end
                        and type(frame['parts']) is list and len(frame['parts']) == 2)
                for lane, part in zip(self.lanes, frame['parts'], strict=True):
                    lane.advance(part, end)
            except ValueError:
                self.valid = False
        recent = self.recent if tick - self.at <= 5 else UNKNOWN
        if not self.valid or not observed:
            self.recent = UNKNOWN
            return [UNKNOWN]*3
        if fresh != UNKNOWN:
            self.at, self.recent = tick, fresh
        if frame is None or any(item is None for item in frame['parts']):
            return [fresh]*3
        a, b = self.lanes
        runs = [a.run(), b.run()]
        # No tie-breaking by client identity, channel ordinal or session name.
        if len(runs[0]) == len(runs[1]):
            return [fresh]*3
        j = int(len(runs[1]) > len(runs[0]))
        ordinary, expired = evidence(runs[j], self.lanes[1-j].groups, end, fresh, recent)
        pause = 0 if ordinary else fresh
        expiry = UNKNOWN if expired else fresh
        return [pause if ordinary else expiry, pause, expiry]
