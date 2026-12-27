"""Passive six-phase compatibility from adjacent requests within one session."""
from collections import Counter, defaultdict
from fractions import Fraction
from typing import NamedTuple

from phase_task_alignment import Envelope

ALL = 63
WINDOW_NS = 250_000_000


class Intake(NamedTuple):
    session: str | None
    service: str
    resource: str | None
    method: str


class History:
    """One same-time batch per step. Equal stamps cannot predict one another."""
    def __init__(self):
        self._last = {}
        self._at = None

    def begin(self,at,batch,reset=False):
        if (type(at) is not int or at<0 or (self._at is not None and at<=self._at)
                or not batch or not all(isinstance(x,Intake) for x in batch)):
            raise ValueError('invalid batch')
        self._at = at
        if reset:
            self._last.clear()
        counts = Counter(x.session for x in batch)
        out = []
        for x in batch:
            prev = self._last.get(x.session) if x.session else None
            if prev is None or at-prev[0]>WINDOW_NS:
                key = (x.method,None,None,None,0)
            else:
                _,a,depth = prev
                same = x.service==a.service
                match = None if x.resource is None or a.resource is None else (
                    same and x.resource==a.resource)
                key = (x.method,a.method,same,match,depth)
            out.append(key)
        for x,key in zip(batch,out,strict=True):
            if x.session:
                if counts[x.session]==1:
                    self._last[x.session] = (at,x,min(6,key[-1]+1))
                else:
                    self._last.pop(x.session,None)
        return tuple(out)


class Adjacent:
    """Train counts once. Never infer absence of a phase from a new key."""
    def __init__(self,records):
        freq = defaultdict(Counter)
        for key,label in records:
            if type(label) is not int or not 0<=label<6:
                raise ValueError('invalid phase')
            freq[key][label] += 1
        self.scores = {}
        for key,counts in freq.items():
            n = sum(counts.values())
            self.scores[key] = tuple(Fraction(n+5-counts[i],n+6) for i in range(6))

    def error(self,key,label):
        values = self.scores.get(key)
        # With no examples, the smoothed class frequency is uniform.
        return Fraction(5,6) if values is None else values[label]

    def predict(self,gate,key):
        return gate.choose(self.scores[key]) if key in self.scores else ALL


def calibrate(table,observations):
    """Samples are (unit, key, true phase). Repeated units contribute a maximum."""
    def rows():
        for unit,key,y in observations:
            if type(y) is not int or not 0<=y<6:
                raise ValueError('invalid phase')
            yield unit,y,table.error(key,y)
    return Envelope(6,rows())


def reconcile(left,right):
    if any(type(x) is not int or not 1<=x<=ALL for x in (left,right)):
        return ALL
    return (left & right) or ALL
