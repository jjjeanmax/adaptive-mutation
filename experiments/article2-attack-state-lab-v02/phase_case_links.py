"""Online, tenant-local context for an incident forecast. No decisions on people.

Call observe() once per second, with all simultaneous alerts of ONE tenant;
observations in the same bucket cannot see one another. Nodes are type-scoped
pseudonyms. Their values never appear in a feature or a prediction.
"""
from collections import deque
from itertools import combinations
from typing import NamedTuple


class Context(NamedTuple):
    seen: int
    direct: int
    mediated: int


def _level(hit, count):
    if not count:
        return -1
    return 0 if not hit else 2 if hit == count else 1


class PastLinks:
    """Store past co-occurrences, optionally requiring an embargo before use."""
    CAP = 16

    def __init__(self, *, lag=0, omit_period=0):
        if any(type(n) is not int or n < 0 for n in (lag, omit_period)):
            raise ValueError("nonnegative seconds and period required")
        self.lag = lag
        self.omit_period = omit_period
        self._last = None
        self._index = 0
        self._edges = {}
        self._queue = deque()

    def _record(self, observations):
        for nodes in observations:
            for v in nodes:
                self._edges.setdefault(v, set())
            for u, v in combinations(nodes, 2):
                if u[0] != v[0]:
                    self._edges[u].add(v)
                    self._edges[v].add(u)

    def _features(self, nodes):
        seen = sum(node in self._edges for node in nodes)
        pairs = direct = eligible = indirect = 0
        for u, v in combinations(nodes, 2):
            if u[0] == v[0]:
                continue
            pairs += 1
            if u not in self._edges or v not in self._edges:
                continue
            if v in self._edges[u]:
                direct += 1
            else:
                eligible += 1
                indirect += int(not self._edges[u].isdisjoint(self._edges[v]))
        return Context(_level(seen,len(nodes)), _level(direct,pairs), _level(indirect,eligible))

    def observe(self, stamp, alerts):
        if type(stamp) is not int or self._last is not None and stamp <= self._last:
            raise ValueError("group all observations at the same second")
        rows = [frozenset(a) for a in alerts]
        if not rows or any(not isinstance(node, tuple) or len(node)!=2 or
                           not all(type(v) is int and v>=0 for v in node)
                           for row in rows for node in row):
            raise ValueError("a batch of typed nonnegative node keys is required")
        self._index += 1
        self._last = stamp
        while self._queue and self._queue[0][0] <= stamp:
            self._record(self._queue.popleft()[1])
        features = [self._features(row) if len(row)<=self.CAP else None for row in rows]
        if not self.omit_period or self._index % self.omit_period:
            usable = [row for row in rows if 0 < len(row)<=self.CAP]
            if usable:
                if self.lag:
                    self._queue.append((stamp+self.lag, usable))
                else:
                    self._record(usable)
        return features
