"""Passive two-resolution comparison for one verified serial task.

Keep precise operation and response history. A longer method-only match
may disambiguate only when both training cohorts supply coherent evidence.
"""
from dataclasses import dataclass

from phase_request_erased import Boundary, Stream, _gap, _trim, m


@dataclass(frozen=True)
class _Trace:
    answer: int
    depth: int
    added: int
    node: object


def _trace(guard, group, history):
    guard.lookup(group, ())
    node = guard.roots[group]
    if node is None:
        return _Trace(m.ALL, 0, 0, None)
    for symbol in history:
        if node.pure:
            break
        nxt = guard._step(node, symbol)
        if nxt is None:
            rare = guard._rare(node, symbol)
            return _Trace(node.answer | rare, node.depth, rare, node)
        node = nxt
    return _Trace(node.answer, node.depth, 0, node)


def _supported(guard, node, split):
    """Two distinct sequences per training cohort. Repeats count once."""
    ids = (set(), set())
    for i, current in zip(m._members(node.group), node.rows):
        for j in m._members(current):
            line = guard.sources[i][j]
            ids[int(line >= split)].add(line)
            if len(ids[0]) >= 2 and len(ids[1]) >= 2:
                return True
    return False


def _pair(guard, group, precise, coarse, split):
    exact = _trace(guard, group, precise)
    answer = exact.answer
    # A pure node can be extended only to a subset of its rows, but a
    # different coarse branch can still protect a conflicting hypothesis.
    if exact.node is None:
        return answer, answer
    # Compute the actual support depth, even after an early pure node.
    node = exact.node
    for symbol in precise[node.depth:]:
        nxt = guard._step(node, symbol)
        if nxt is None:
            break
        node = nxt
    expanded = guard.roots[group]
    for symbol in coarse:
        nxt = guard._step(expanded, symbol)
        if nxt is None:
            break
        expanded = nxt
    if (expanded.depth <= node.depth or not expanded.pure
            or not _supported(guard, expanded, split)):
        return answer, answer
    witness = expanded.answer
    if witness & answer:
        return answer, witness | exact.added
    return answer, answer | witness


class Resolution:
    def __init__(self, first, second):
        first = tuple(first)
        self._split = len(first)
        self._boundary = Boundary(first, second)

    def stream(self):
        return Compared(self)


class Compared(Stream):
    def __init__(self, model):
        super().__init__(model._boundary)
        self._model = model
        self._coarse = (m.START,)
        self._last = None

    def issue(self, number, method, op):
        """Return the baseline and candidate bitsets on identical observations."""
        if self._last is not None:
            raise ValueError("previous request still pending")
        if type(number) is not int or number < self._next:
            raise ValueError("invalid or repeated sequence number")
        gap = _gap(number - self._next, None)
        group = m.choices(method, op)
        coarse = tuple(_trim(gap + self._coarse))
        precise = tuple(_trim(gap + self._history))
        result = _pair(self._guard, group, precise, coarse, self._model._split)
        self._pending = group
        self._next = number + 1
        self._history = precise
        self._coarse = coarse
        self._last = m.symbols(m.choices(method, None), None)
        return result

    def finish(self, status, *, confirmed=None):
        super().finish(status, confirmed=confirmed)
        self._coarse = tuple(_trim((self._last,) + self._coarse))
        self._last = None
