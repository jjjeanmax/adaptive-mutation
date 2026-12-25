"""Passive request scope per assignment. Only anonymous relations leave the reader."""
from collections import Counter
from typing import NamedTuple

from phase_attribution import valid
from phase_order_match import OrderHistory


class Relation(NamedTuple):
    # None means that a source did not establish the fact.
    seen: bool | None
    changed: bool | None
    listed: bool | None


class Evidence(NamedTuple):
    policy: tuple
    prefix: tuple
    outside: bool
    excess: bool
    earlier: bool
    expected_next: bool
    resource: Relation
    recipient: Relation
    shape: tuple


def _roster(items):
    return items is None or (type(items) is frozenset and all(map(valid,items)))


def _relation(now, seen, last, roster):
    if not now:
        return Relation(None,None,None)
    return Relation(now.issubset(seen), now!=last if last else None,
                    now.issubset(roster) if roster is not None else None)


class ScopeHistory:
    """Supply opaque, field-scoped keys only. A missing roster is not disapproval.

    A single writer must enroll one instance per session, task, and version.
    The input is the prefix already received at one observation cut. Caller
    establishes source independence, complete bindings and freshness.
    """

    def __init__(self,session,task,version,expected,*,resources=None,recipients=None):
        self.base = OrderHistory(session,task,version,expected)
        if not self.base.active or not _roster(resources) or not _roster(recipients):
            raise ValueError('invalid assignment')
        self.keys = {}
        self.policy = tuple(self._alias(op) for op in expected)
        self.prefix = []
        self.remaining = 0
        self.rosters = (resources,recipients)
        self.seen = (set(),set())
        self.last = [None,None]

    def _alias(self,op):
        return self.keys.setdefault(op,len(self.keys))

    def step(self,order,request,operation,resources,recipients,shape,*,complete):
        if (len(self.prefix)>=4096 or
                not all(_roster(x) and (x is None or len(x)<=256) for x in (resources,recipients))
                or type(shape) is not tuple or len(shape)>256
                or any(type(v) is not int or v<0 or v>6 for v in shape)):
            self.base.active = False
            return None
        earlier = self.base.ever
        row = self.base.step(order,request,operation,complete=complete)
        if row.outside is None:
            return None
        code = self._alias(operation)
        self.prefix.append(code)
        expected = self.remaining<len(self.policy) and self.policy[self.remaining]==code
        if expected:
            self.remaining += 1
        effects = []
        for j,now in enumerate((resources,recipients)):
            effects.append(_relation(now,self.seen[j],self.last[j],self.rosters[j]))
            if now:
                self.seen[j].update(now)
                self.last[j] = now
        return Evidence(self.policy,tuple(self.prefix),row.outside,row.excess,
                        earlier,expected,*effects,tuple(sorted(shape)))


METHODS = ('order','types','scope','full')


def levels(row,method):
    """Nested feature cells, shared fallback for rare prefixes."""
    if method not in METHODS:
        raise ValueError('method')
    branch = (row.outside,row.earlier,row.excess,row.expected_next,
              row.prefix[-1] in row.prefix[:-1])
    yield ()
    yield (row.outside,)
    yield branch
    extra = ()
    if method in ('types','full'):
        extra += (row.shape,)
        yield branch+extra
    if method in ('scope','full'):
        extra += (row.resource,row.recipient)
        yield branch+extra
    yield branch+extra+(row.policy,row.prefix)


class Frequencies:
    """Counts learned from disjoint tasks. Never update during evaluation."""
    def __init__(self):
        self.table = Counter()
        self.locked = False

    def add(self,row,positive):
        if self.locked or type(positive) is not bool:
            raise ValueError('training is closed or outcome unavailable')
        for method in METHODS:
            for cell in levels(row,method):
                self.table[method,cell,positive] += 1

    def freeze(self):
        if not self.table:
            raise ValueError('no observations')
        self.locked = True

    def estimate(self,row,method):
        """Return an exact probability fraction and a selective binary decision."""
        if not self.locked:
            raise ValueError('training is not closed')
        if row is None:
            return None
        a,b = 1,2
        for cell in levels(row,method):
            p = self.table[method,cell,True]
            n = p+self.table[method,cell,False]
            if n:
                weight = 8 if cell else 2
                a,b = p*b+weight*a,(n+weight)*b
        return a,b,(True if a*20>=19*b else False if a*20<=b else None)
