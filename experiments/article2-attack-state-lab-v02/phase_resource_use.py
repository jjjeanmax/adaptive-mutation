"""Observer of prior reads for a same-day, ordered, authenticated metadata stream.

An object denotes the reported path key in one service. A write is a
candidate boundary, not a content identifier. There are no phase labels.
All readings in a time group see the same state. Consumption and delivery
of the current response are never assumed. No access-control side effects.
"""
from collections import Counter
from fractions import Fraction
from typing import NamedTuple


class Event(NamedTuple):
    session: str
    actor: str
    at: int
    day: str
    service: str
    action: str
    obj: str
    arg: str
    ok: bool

    def read(self):
        return self.action in ('read_file', 'read_bytes')


class _State:
    __slots__ = ('owner','readers')

    def __init__(self,owner=None):
        self.owner = owner
        self.readers = set()


class History:
    def __init__(self):
        self.stamp = -1
        self.day = ''
        self.open = None
        self.objects = {}
        self.reads = Counter()
        self.pending = []

    def begin(self, stamp, day):
        if (self.open is not None or type(stamp) is not int or stamp<=self.stamp
                or type(day) is not str or len(day)!=10 or day<self.day):
            raise ValueError('bad chronology')
        if self.day!=day:
            self.reads.clear()
            self.objects.clear()
        self.open = stamp
        self.day = day

    def issue(self,session,actor,service,action,obj,arg):
        if self.open is None or any(type(v) is not str or not v for v in
                                    (session,actor,service,action,obj,arg)):
            raise ValueError('missing group or identifier')
        if not ((service=='owncloud' and action in ('write_file','delete','read_file','read_bytes'))
                or (service=='gitlab' and action in ('commit','read_file'))):
            raise ValueError('invalid operation')
        is_read = action in ('read_file','read_bytes')
        self.pending.append((session,actor,(service,obj),is_read))
        if not is_read:
            return None
        # Same binning in both arms. Never identify an actor in the score table.
        base = (service,action,min(3,self.reads[session,actor]))
        state = self.objects.get((service,obj))
        if state is None:
            return base+(0,0,0)
        owner = state.owner
        change = 0 if owner is None else 3 if owner is False else 1 if owner==actor else 2
        mine = actor in state.readers
        others = len(state.readers)>int(mine)
        return base+(change,int(mine),int(others))

    def close(self,outcomes,*,lost=False):
        if (self.open is None or not self.pending or len(outcomes)!=len(self.pending)
                or type(lost) is not bool or any(type(t) is not bool for t in outcomes)):
            raise ValueError('invalid responses')
        if not lost:
            writes = {}
            for (_,actor,key,is_read),ok in zip(self.pending,outcomes,strict=True):
                if not is_read and ok:
                    # Even two writes by one actor have no known internal order.
                    writes[key] = False if key in writes else actor
            for key,actor in writes.items():
                self.objects[key] = _State(actor)
            for (session,actor,key,is_read),ok in zip(self.pending,outcomes,strict=True):
                if is_read:
                    self.reads[session,actor] += 1
                    if ok and key not in writes:
                        if key not in self.objects:
                            self.objects[key] = _State()
                        self.objects[key].readers.add(actor)
        self.stamp,self.open = self.open,None
        self.pending.clear()


class Contrast:
    """Fixed likelihood ordering learned on a separate generator only."""
    def __init__(self,bins):
        if not bins or any(type(a) is not int or type(b) is not int or min(a,b)<0
                           or a+b==0 for a,b in bins.values()):
            raise ValueError('empty or invalid counts')
        n0 = sum(a for a,b in bins.values())
        n1 = sum(b for a,b in bins.values())
        if min(n0,n1)<=0:
            raise ValueError('both training classes required')
        # Common normalization for a fixed alphabet cancels in the rank.
        values = {k:Fraction(2*b+1,2*a+1) for k,(a,b) in bins.items()}
        # Fraction ranks, including ties, use exact integer comparisons.
        rank = {v:i+1 for i,v in enumerate(sorted(set(values.values())))}
        self.ranks = {k:rank[v] for k,v in values.items()}
        weights = Counter()
        for k,(a,_) in bins.items():
            weights[self.ranks[k]] += a
        self.cut = len(rank)+1
        used = 0
        for r in range(len(rank),0,-1):
            if (weights[r]+used)*20>n0:
                break
            self.cut = r
            used += weights[r]

    def predict(self,key):
        score = self.ranks.get(key,0)
        return score, int(score>=self.cut)
