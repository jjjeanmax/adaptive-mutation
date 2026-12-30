"""Loss-tolerant exact lookup by shared suffix search with early pure-node exit."""
from functools import lru_cache

from phase_request_automaton import Compiled
import phase_request_marginal as m


class FastProjection:
    def __init__(self, base):
        self.base = base
        self.roots = {}
        # Partial matches are always scoped to this training model.
        self._step = lru_cache(32768)(self._narrow)

    def _node(self, group, depth, matches):
        sources = [self.base._indexes[i] for i in m._members(group)]
        total = sum(v.bit_count() for v in matches)
        if total < m.SUPPORT:
            return None
        first, second = [0]*6, [0]*6
        for mask, ds in zip(matches, sources):
            if mask:
                for q, n in enumerate(m._frequent(mask, ds.labels)):
                    first[q] += n
                for q, n in enumerate(m._frequent(mask & ds.second, ds.labels)):
                    second[q] += n
        answer = m._mask(first) | m._leaders(second) | m._leaders(
            [x-y for x, y in zip(first, second)])
        return Node(group, depth, matches, answer, max(first) == total)

    def _narrow(self, node, symbol):
        masks = tuple(mask & m._compatible(self.base._indexes[i].columns[node.depth], symbol)
                      for i, mask in zip(m._members(node.group), node.rows))
        return self._node(node.group, node.depth+1, masks)

    def __call__(self, group, history):
        if group not in self.roots:
            self.roots[group] = self._node(group, 0,
                tuple(self.base._indexes[i].every for i in m._members(group)))
        best = self.roots[group]
        if best is None:
            return m.ALL
        for sym in history:
            if best.pure:
                break
            nxt = self._step(best, sym)
            if nxt is None:
                break
            best = nxt
        return best.answer

    def cache_clear(self):
        self._step.cache_clear()
        self.roots.clear()


class Node:
    __slots__ = ('group', 'depth', 'rows', 'answer', 'pure')

    def __init__(self, group, depth, masks, answer, pure):
        self.group = group
        self.depth = depth
        self.rows = masks
        self.answer = answer
        self.pure = pure


class Indexed(Compiled):
    def __init__(self, first, second):
        super().__init__(first, second)
        self.base._lookup = FastProjection(self.base)
