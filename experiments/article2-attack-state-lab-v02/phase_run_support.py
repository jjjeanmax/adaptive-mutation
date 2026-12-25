"""Passive recency checks on top of the frozen run-length monitor."""
from phase_boundary import DELAY, MS, STEP, UNKNOWN, rate
from phase_run_age import AgeMonitor

RULES = ('prior', 'continue_only', 'ordinary_only', 'combined', 'plus_q1')


def continuation(lanes, end, phase):
    """False if no unique line of repeated narrow groups is observable."""
    runs = [lane.run() for lane in lanes]
    if len(runs[0]) == len(runs[1]):
        return False, False
    groups = max(runs, key=len)
    if len(groups) < 4:
        return False, False
    trail = groups[-4:]
    age = end - trail[-1][1]
    if phase == 3:
        supported = all(g[2:] == (1, 200) for g in trail) and age < STEP
        return supported, False
    repeated = all(g[2:] == (2, 200) for g in trail)
    if not repeated:
        return False, False
    interval = rate(groups)
    return age < STEP and interval <= 2 * STEP, 2 * age >= interval


def active_background(lanes, end):
    """Require two distinct recent bursts and a separate, observed quiet line."""
    for i, lane in enumerate(lanes):
        history = lane.groups
        other = lanes[1-i].groups
        if not other or len(history) < 2:
            continue
        if (end-other[-1][1] >= 200*MS and end-history[-2][1] <= 250*MS and
                end-history[-1][1] < STEP and history[-2][1] > other[-1][1] and
                all(g[2] == 3 for g in history[-2:])):
            return True
    return False


class SupportMonitor:
    """One trusted scope. No feedback from an inferred label to the base state."""
    def __init__(self, limits):
        self.base = AgeMonitor(limits)

    @property
    def valid(self):
        return self.base.valid

    def step(self, tick, frame, strict, *, available, recent):
        prior = self.base.step(tick, frame, strict, available=available, recent=recent)[2]
        same = (prior,) * len(RULES)
        if (not self.valid or not available or frame is None or
                any(item is None for item in frame['parts'])):
            return same
        end = tick * STEP - DELAY
        series = self.base.series
        lanes = self.base.lanes
        ordinary = work = extra = prior
        if strict == UNKNOWN and series.last == 0 and tick-series.seen <= 3:
            if active_background(lanes, end):
                ordinary = 0
        if strict in (1, 3, 4):
            support, gap = continuation(lanes, end, strict)
            age = (tick-series.since) * STEP
            if support and strict in (3, 4):
                work = strict
            if strict == 4 and gap and 4*age >= 3*self.base.limits[4]:
                work = UNKNOWN
            if strict == 1 and support:
                extra = strict
        combined = ordinary if strict == UNKNOWN else work
        return prior, work, ordinary, combined, extra if strict == 1 else combined
