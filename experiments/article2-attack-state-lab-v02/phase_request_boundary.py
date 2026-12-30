"""Preserve rare counterexamples at the first unsupported history length.

Read-only candidate for an already bound stream. It may add a hypothesis,
never substitute a decision supported by two examples for the base result.
"""
from functools import lru_cache

from phase_request_partial_index import FastProjection, m
from phase_request_pooled import _index


class Guard(FastProjection):
    def __init__(self, base, sources):
        super().__init__(base)
        self.sources = sources
        self._rare = lru_cache(8192)(self._at_boundary)

    def _at_boundary(self, node, symbol):
        seen = set()
        mask = 0
        for i, current in zip(m._members(node.group), node.rows):
            data = self.base._indexes[i]
            rows = current & m._compatible(data.columns[node.depth], symbol)
            for q, bitset in enumerate(data.labels):
                if rows & bitset:
                    mask |= 1 << q
                    if mask & (mask-1):
                        return 0
            seen.update(self.sources[i][j] for j in m._members(rows))
        return mask if len(seen) >= 2 else 0

    def lookup(self, group, history):
        if group not in self.roots:
            self.roots[group] = self._node(group, 0,
                tuple(self.base._indexes[i].every for i in m._members(group)))
        best = self.roots[group]
        if best is None:
            return m.ALL, m.ALL
        for symbol in history:
            if best.pure:
                break
            nxt = self._step(best, symbol)
            if nxt is None:
                return best.answer, best.answer | self._rare(best,symbol)
            best = nxt
        return best.answer, best.answer

    def cache_clear(self):
        super().cache_clear()
        self._rare.cache_clear()


class Boundary:
    def __init__(self, first, second):
        a,b = (tuple(tuple(s) for s in g) for g in (first,second))
        model = m.Marginal(a,b)
        columns = [[] for _ in m.OPS]
        for j, line in enumerate(a+b):
            for op, _, _ in line:
                columns[_index(op)].append(j)
        self.guard = Guard(model, columns)
        model._lookup = self.guard.lookup
        self.model = model

    def stream(self):
        """issue returns (standard, widened) for a paired comparison."""
        return self.model.stream()
