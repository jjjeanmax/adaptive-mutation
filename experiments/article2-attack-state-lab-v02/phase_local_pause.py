"""Restrict a prior expiry to sustained gaps on the affected line."""
from phase_boundary import Boundary, MS, STEP, UNKNOWN, DELAY, rate, backed

NAMES = ('selective', 'strict', 'local_only')


def compare(groups, other, end, fresh, recent, prior):
    """Apply the prior pause only with a current watermark from this line."""
    if len(groups) < 4:
        return [fresh]*3
    age = end-groups[-1][1]
    normal = rate(groups)
    supported = backed(other, groups[-1][1], end)
    # A cached positive burst may support this decision even when a newer
    # burst snapshot was lost. This line's own watermark must be current.
    stable = all(v[2] == 1 and v[3] == 200 for v in groups[-4:])
    regular = stable and all(25*MS <= b[0]-a[1] <= 200*MS
                             for a,b in zip(groups[-4:], groups[-3:]))
    early = (regular and recent == 3 and age >= 150*MS
             and 2*age > groups[-1][1]-groups[-4][1])
    quiet = age >= max(200*MS, 2*normal)
    ordinary = (supported and age <= 750*MS and (early or quiet)
                and (fresh == UNKNOWN or fresh == recent and fresh != 0))
    if ordinary:
        return [0, prior[1], prior[1]]
    # Restrict expiry of repeated q1/q4 to longer pauses than in boundary.
    # An already observed change in the current group has separate evidence.
    if prior[2] != UNKNOWN or fresh not in (1, 4):
        return [prior[0]]*3
    strict = UNKNOWN if age >= normal else fresh
    local = UNKNOWN if age*4 >= normal*3 else fresh
    return [local, strict, local]


class LocalPause:
    def __init__(self):
        self.base = Boundary()

    def step(self, tick, events, frame, fresh, observed):
        tracker = self.base
        recent = tracker.recent if tick - tracker.at <= 5 else UNKNOWN
        original = tracker.step(tick, events, frame, fresh, observed)
        if not tracker.valid or not observed or frame is None:
            return original
        end = tick*STEP-DELAY
        runs = [lane.run() for lane in tracker.lanes]
        if len(runs[0]) == len(runs[1]):
            return original
        j = int(len(runs[1]) > len(runs[0]))
        if frame['parts'][j] is None:
            return [fresh]*3
        return compare(runs[j], tracker.lanes[1-j].groups, end, fresh, recent, original)
