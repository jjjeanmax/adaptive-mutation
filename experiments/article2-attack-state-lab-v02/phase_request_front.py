"""Compile stopped reverse-history queries, including missing attributes.

Only a trusted serial stream is supported. Input symbols use the same bit
sets as phase_request_marginal. Neither task identities nor labels are used
when looking up an observation. Outputs are (344, 349R) sets of hypotheses.
"""
from collections import deque

from phase_request_boundary import Boundary, m
from phase_request_automaton import _KEYS

_UNKNOWN = (m.ALL, m.ALL)
_SYMBOLS = (m.START,) + tuple(m.symbols(g, status) for g in _KEYS
                             for status in (200, 401, None))
_MEMBERS = {s: tuple(m._members(s)) for s in _SYMBOLS}


class _Branch:
    __slots__ = ('answer', 'edges')

    def __init__(self, value):
        self.answer = (value, value)
        self.edges = {}


class Front:
    """A per-column DAG. An uncompiled edge uses the exact slower path."""

    def __init__(self, first, second, *, limit=1024):
        if type(limit) is not int or limit < 0:
            raise ValueError('invalid per-column budget')
        self.original = Boundary(first, second)
        self.guard = self.original.guard
        self.roots = {}
        self.states = self.uncompiled = self.edges = 0
        for g in _KEYS:
            ids = tuple(m._members(g))
            indexes = tuple(self.guard.base._indexes[i] for i in ids)
            every = tuple(data.every for data in indexes)
            self.roots[g] = self._build(g, indexes, every, limit)
        self.guard.cache_clear()

    def _build(self, group, indexes, every, limit):
        # Breadth first, so a fixed budget never favours a single long trace.
        queue = deque()
        seen = {}

        def emit(depth, rows):
            signature = (depth, rows)
            if signature in seen:
                return seen[signature]
            node = self.guard._node(group, depth, rows)
            if node is None:
                return _UNKNOWN
            if node.pure or depth == m.DEPTH:
                return node.answer, node.answer
            if len(seen) >= limit:
                self.uncompiled += 1
                return None
            branch = seen[signature] = _Branch(node.answer)
            queue.append((node, branch))
            return branch

        root = emit(0, every)
        while queue:
            node, branch = queue.popleft()
            depth = node.depth
            parts = [tuple(row & bits for bits in data.columns[depth])
                     for row, data in zip(node.rows, indexes)]
            variants = {}
            for sym, members in _MEMBERS.items():
                narrowed = []
                for part in parts:
                    union = 0
                    for bit in members:
                        union |= part[bit]
                    narrowed.append(union)
                key = tuple(narrowed)
                if key not in variants:
                    if sum(x.bit_count() for x in key) < m.SUPPORT:
                        alt = self.guard._at_boundary(node, sym)
                        nxt = (node.answer, node.answer | alt)
                    else:
                        nxt = emit(depth+1, key)
                    variants[key] = nxt
                branch.edges[sym] = variants[key]
                self.edges += 1
        self.states += len(seen)
        return root

    def stream(self):
        return Stream(self)

    def lookup(self, group, history):
        node = self.roots[group]
        if type(node) is tuple:
            return node
        if node is None:
            return None
        for sym in history:
            node = node.edges.get(sym)
            if type(node) is not _Branch:
                return node
        return node.answer

    def row(self, history):
        return tuple(self.lookup(g, history) or self.guard.lookup(g,history) for g in _KEYS)


class Stream(m.Stream):
    def __init__(self, model):
        super().__init__(model)
        self.slow = 0

    def issue(self, method, op):
        if self._pending is not None:
            raise ValueError('previous request still pending')
        group = m.choices(method, op)
        answer = self._model.lookup(group, self._history)
        if answer is None:
            self.slow += 1
            answer = self._model.guard.lookup(group, self._history)
        self._pending = group
        return answer

    def record(self, method, op, status):
        """Close a request whose prediction was selected from a prepared row."""
        if self._pending is not None:
            raise ValueError('previous request still pending')
        group = m.choices(method, op)
        symbol = m.symbols(group, status)
        self._history = (symbol,) + self._history[:m.DEPTH-1]

    def prepare(self):
        if self._pending is not None:
            raise ValueError('cannot speculate about an open request')
        return self._model.row(self._history)
