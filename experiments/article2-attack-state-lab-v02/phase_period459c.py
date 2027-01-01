"""Event cadence estimated from overlapping two-gap periods.

Diagnostic, passive and symmetric in the two opaque lanes. No references
to the current response, phase length, task name or clock of the script.
"""
from statistics import median
from phase_occupancy459 import Occupancy, Stream, Lane, ALL
from phase_marginal447 import maximum


def period(gaps):
    if len(gaps)<2 or any(not (0 < d < float('inf')) for d in gaps):
        raise ValueError('positive finite intervals required')
    return median(a+b for a,b in zip(gaps,gaps[1:]))/2


class Cycle(Lane):
    def view(self,t):
        if len(self.gaps)<3:
            return super().view(t)
        if not t>self.stamp:
            raise ValueError('completion must precede decision')
        ratio = (t-self.stamp)/period(self.gaps)
        return self.items,1+sum(ratio>=r for r in (.5,1,1.5,2,3,5))


class Cycles(Stream):
    def __init__(self,*,drop=False):
        super().__init__(drop=drop)
        self.lanes = (Cycle(),Cycle())


def erased(view):
    h,age = view
    if any(v is None for v in h):
        raise ValueError('need complete training observation')
    for offset in range(5):
        yield tuple(None if i%5==offset else x for i,x in enumerate(h)),age


class Learned:
    def __init__(self):
        # The two complete tables are never modified by erased examples.
        self.full,self.partial = Occupancy(None),Occupancy(None)

    def observe(self,x,q):
        self.full.observe(x,q)
        for v in erased(x):
            self.partial.observe(v,q)

    def predict(self,x):
        # Interleaved order is (plain, trained for losses).
        a = self.full.votes(x,True)
        b = self.partial.votes(x,True) if None in x[0] else a
        return tuple((maximum(v) or ALL,v) for v in (a,b))


def policy(f):
    mask,votes = f
    return mask in (8,16),2*(votes[3]+votes[4])>sum(votes)
