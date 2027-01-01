"""Passive joint state and one-tick transition probabilities on opaque lanes."""
from functools import lru_cache
from math import isfinite
from phase_period459c import Cycles, Cycle, ALL
from phase_marginal447 import maximum

# Fixed before replay. Only a transition OUTSIDE the current modal set
# justifies widening it. Risk of an already detected change does not.
LIMIT = .02
PRIOR = 12
PPM = 1_000_000


def conditional_age(items, gaps, elapsed):
    """Last known delay from this kind of completion to its next receipt.

    Do not use the duration of a burst, current phase, trial or clock.
    A recorded gap is usable even if the successor metadata were lost.
    """
    if len(gaps) != max(0,len(items)-1) or not isfinite(elapsed) or elapsed<=0:
        raise ValueError('incomplete clock')
    if not items or items[-1] is None:
        return -1
    for i in range(len(items)-2,-1,-1):
        if items[i] is not None and items[i][0]==items[-1][0]:
            delay = gaps[i]
            if not isfinite(delay) or delay<=0:
                raise ValueError('invalid conditional delay')
            return sum(elapsed >= delay*r for r in (.25,.5,.75,1,1.25,1.5,2,3))
    return -1


class Clock(Cycle):
    def view(self,t):
        if not isfinite(t):
            raise ValueError('invalid time')
        items,age = super().view(t)
        dt = t-self.stamp if items else 1
        return items,age,self.gaps[-5:],dt


class Monitor(Cycles):
    def __init__(self, *, drop=False):
        super().__init__(drop=drop)
        self.lanes = Clock(),Clock()


def features(view):
    items,age,gaps,dt = view
    return items,age,conditional_age(items,gaps,dt)


def augmented(view):
    # Drop before calculating the repeat delay. No dependence on unseen
    # operation names, including the case of loss at the right boundary.
    h,age,gaps,dt = view
    yield features(view)
    for k in range(min(5,len(h))):
        x = tuple(None if i%5==k else e for i,e in enumerate(h))
        yield features((x,age,gaps,dt))


def contexts(x):
    h,age,local = x
    partial = None in h
    yield partial,(),None,None
    for n in (1,3,6):
        if len(h) >= n:
            tail = h[-n:]
            yield partial,tail,None,None
            yield partial,tail,age,None
            if local>=0:
                yield partial,tail,age,local


def decide(joint):
    """Cells 0..5 describe unchanged states, 6..11 newly entered states."""
    if len(joint)!=12 or min(joint)<0 or not all(map(isfinite,joint)):
        raise ValueError('invalid joint distribution')
    total = sum(joint)
    if not total or abs(total-1)>1e-8:
        raise ValueError('not normalised')
    votes = tuple(joint[i]+joint[i+6] for i in range(6))
    mode = maximum(votes)
    risk = sum(joint[6:])
    outside = sum(joint[i+6] for i in range(6) if not mode & (1<<i))
    guard = mode
    if outside>=LIMIT:
        # Keep enough possible destinations to bound the omitted transition
        # mass. Ties are added together and never broken by the class index.
        for value in sorted(set(joint[6:]),reverse=True):
            for i,p in enumerate(joint[6:]):
                if value==p and not guard & (1<<i):
                    guard |= 1<<i
                    outside -= p
            if outside<LIMIT:
                break
    return mode, guard, round(PPM*risk)


class Fit:
    def __init__(self):
        self.table = {}
        self.frozen = False

    def observe(self,view,previous,current):
        if self.frozen or any(type(q) is not int or q not in range(6)
                              for q in (previous,current)):
            raise ValueError('training only with valid states')
        target = current+6*(previous!=current)
        for x in augmented(view):
            for key in contexts(x):
                self.table.setdefault(key,[0]*12)[target] += 1

    def freeze(self):
        if self.frozen or not self.table:
            raise ValueError('need populated, unfrozen training table')
        self.frozen = True
        table = self.table

        @lru_cache(maxsize=32768)
        def predict(x):
            p = None
            for key in contexts(x):
                counts = table.get(key)
                if counts is None:
                    continue
                total = sum(counts)
                if p is None:
                    p = tuple(k/total for k in counts)
                else:
                    p = tuple((k+PRIOR*v)/(total+PRIOR) for k,v in zip(counts,p))
            if p is None:
                return ALL,ALL,None
            return decide(p)
        return predict
