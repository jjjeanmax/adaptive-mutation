"""Previous associations of an object with the same account and detector.

IDs stay in per-organization state. An equal timestamp cannot supply history.
A repeated association neither licenses a request nor proves routine use.
"""
from collections import deque


def ratio(n,total):
    return 0 if not n else 2 if n == total else 1


class Repetition:
    def __init__(self, omit_period=0, lag=0):
        if any(type(x) is not int or x < 0 for x in (omit_period,lag)):
            raise ValueError("invalid delivery settings")
        self.period,self.lag = omit_period,lag
        self.last = None
        self.groups = 0
        self.pending = deque()
        self.user,self.triple = set(),set()

    def before(self, second, rows):
        if (type(second) is not int or self.last is not None and second<=self.last
                or type(rows) is not tuple or not rows):
            raise ValueError("one batch per occupied second")
        for d,u,nodes in rows:
            if (not isinstance(d,str) or not d or u is not None and type(u) is not int
                    or type(nodes) is not frozenset
                    or any(type(k) is not int or k not in range(5) or type(v) is not int
                           for k,v in nodes)):
                raise ValueError("detector, account and typed objects required")
        self.last = second
        while self.pending and self.pending[0][0]<second:
            _,items = self.pending.popleft()
            for d,u,nodes in items:
                for x in nodes:
                    self.user.add((u,x))
                    self.triple.add((d,u,x))
        if not self.period or self.groups%self.period:
            entries = tuple(r for r in rows if r[1] is not None and r[2])
            if entries:
                self.pending.append((second+self.lag,entries))
        self.groups += 1
        return tuple(self._features(*r) for r in rows)

    def _features(self,d,u,nodes):
        if u is None or not nodes:
            return ()
        shared = sum((u,x) in self.user for x in nodes)
        same = sum((d,u,x) in self.triple for x in nodes)
        return ratio(shared,len(nodes)),ratio(same,len(nodes))


def extend(prefix, extra):
    """Only refine an existing complete profile, retaining every parent."""
    return prefix+extra if len(prefix)==5 else prefix
