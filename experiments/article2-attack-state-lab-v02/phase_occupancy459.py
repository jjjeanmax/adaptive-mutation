"""Passive two-lane estimates between events, no actor names or task labels.

The receiver exposes completions on opaque serial lanes and the server
registrations accepted so far. A compatible response need not identify a
unique operation. Each such completion is stored as a set, never silently
resolved by later messages. Loss below means missing completion metadata,
not loss of the lane or of the bookkeeping for outstanding calls.
"""
from statistics import median

from phase_continuation451 import Pending
from phase_marginal447 import maximum

WIDTH = 6
ALL = 63
RULES = ('never', 'always', 'repeat', 'direct', 'phase', 'no_age')
STATES = ('last', 'no_age', 'phase')


class Lane:
    def __init__(self):
        self.items = ()
        self.gaps = ()
        self.stamp = None
        self.n = 0

    def add(self, t, kinds, code, drop=False):
        if self.stamp is not None:
            if not t > self.stamp:
                raise ValueError('unordered completion')
            self.gaps = self.gaps[-8:] + (t-self.stamp,)
        self.stamp = t
        self.n += 1
        self.items = self.items[1-WIDTH:] + ((None if drop else (kinds,code)),)

    def view(self, t):
        if self.stamp is None:
            return (), -1
        if not t > self.stamp:
            raise ValueError('completion must precede decision')
        # Relative age in units of observed cadence, without assuming
        # any fixed stage duration or fixed gap between requests.
        age = t-self.stamp
        if len(self.gaps) < 3:
            return self.items, 0
        scale = median(self.gaps)
        return self.items, 1 + sum(age >= s*scale for s in (0.5, 1, 1.5, 2, 3, 5))


class Stream:
    def __init__(self, *, drop=False):
        self.pending = Pending()
        self.lanes = (Lane(), Lane())
        self.drop = drop
        self.last = -1

    def feed(self, t, lane, op, status):
        if t <= self.last:
            raise ValueError('unordered input')
        self.last = t
        if lane is None:
            self.pending.append(op,status)
            return
        _,kinds = self.pending.finish(lane,status)
        x = self.lanes[lane]
        x.add(t,kinds,status,self.drop and x.n % 5 == 4)

    def view(self, t):
        if t <= self.last:
            raise ValueError('input from decision time or later')
        return tuple(x.view(t) for x in self.lanes)


def keys(view, timed):
    h, age = view
    # Back off only at the left edge, never splice over a missing symbol.
    for depth in range(len(h),0,-1):
        tail = h[-depth:]
        if timed and age > 0:
            yield tail,age
        yield tail,0


class Occupancy:
    """Train on equal-duration time slices instead of incoming requests."""
    def __init__(self, baseline):
        self.counts = {}
        self.baseline = baseline

    def observe(self, view, q):
        if type(q) is not int or q not in range(6):
            raise ValueError('invalid phase')
        for k in keys(view,True):
            self.counts.setdefault(k,[0]*6)[q] += 1

    def votes(self, view, timed):
        if not view[0]:
            return (1,0,0,0,0,0)
        for k in keys(view,timed):
            v = self.counts.get(k)
            if v is not None:
                return tuple(v)
        return (0,)*6

    def last(self, history):
        if not history:
            return 1
        if any(e is None or len(e[0])!=1 for e in history):
            return ALL
        h = tuple((k[0],code) for k,code in history)
        return self.baseline(h[:-1],h[-1][0])

    def issue(self, view):
        timed = self.votes(view,True)
        untimed = self.votes(view,False)
        return (self.last(view[0]), maximum(untimed) or ALL,
                maximum(timed) or ALL),timed


def act(views, forecasts):
    # The direct rule uses the same votes and the same backoff as the six-
    # phase estimate. Adding q3 and q4 votes before deciding is equivalent
    # to training on their single binary indicator for these fixed features.
    if len(views)!=2 or len(forecasts)!=2:
        raise ValueError('two lanes required')
    repeat = any(sum(e is not None and e[1]==200 and
                     all(k in ('C','H','J') for k in e[0]) for e in h)>=2
                 for h,_ in views)
    direct = any(2*(v[3]+v[4]) > sum(v) for _,v in forecasts)
    def focus(i):
        return any(m[i] in (8,16) for m,_ in forecasts)
    return (False,True,repeat,direct,focus(2),focus(1))


def action(views, model):
    return act(views,tuple(model.issue(x) for x in views))
