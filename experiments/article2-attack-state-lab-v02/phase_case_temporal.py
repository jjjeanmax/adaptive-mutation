"""Streaming incident context for a passive observer, never an attack phase.

Each reference verdict has one known arrival on a common clock, one scope
and one signal. The caller must guarantee disjoint references and queries.
Treat simultaneous arrivals as an unordered batch. A query never commits
its own label. No grades are deduced from missing records.
"""
from collections import deque
from functools import lru_cache

from phase_case_context import BOTH, verdict
from phase_case_resolution import EMPTY, ResolvedHistory, Vote


@lru_cache(maxsize=16384)
def _window_vote(h, n, tied_hits, tied_n, take):
    # Fixed window size n. Only the boundary timestamp is partially included.
    # Average the tied group for the forecast; use its entire range for sets.
    low = h + max(0, take - (tied_n - tied_hits))
    high = h + min(take, tied_hits)
    plain = verdict(low, n) | verdict(high, n)
    # Sorting with one inserted or deleted review can change the #TP in
    # a full window by at most one. A label substitution attains either
    # extreme. For a changing denominator, a deletion or insertion is also
    # bounded by one substitution (a singleton may become empty).
    stable = plain | verdict(max(0, low-1), n) | verdict(min(n, high+1), n)
    if low == high:
        return Vote(low, n, plain, stable)
    return Vote(h*tied_n + take*tied_hits, n*tied_n, plain, stable)


class Window:
    """Bounded prefix or suffix, preserving all ties at the cutoff."""
    __slots__ = ('_size', '_first', '_groups', '_last', '_n', '_h')

    def __init__(self, first=False, size=20):
        if type(size) is not int or size < 1 or type(first) is not bool:
            raise ValueError('invalid review window')
        self._size = size
        self._first = first
        self._groups = deque()
        self._last = -1
        self._n = self._h = 0

    def add(self, at, positive):
        if (type(at) is not int or at < 0 or at < self._last
                or type(positive) is not bool):
            raise ValueError('invalid time or review')
        self._last = at
        rows = self._groups
        if rows and rows[-1][0] == at:
            row = rows[-1]
        elif self._first and self._n >= self._size:
            return
        else:
            row = [at, 0, 0]
            rows.append(row)
        row[1] += positive
        row[2] += 1
        self._h += positive
        self._n += 1
        if not self._first:
            while self._n - rows[0][2] >= self._size:
                _, h, n = rows.popleft()
                self._h -= h
                self._n -= n

    def vote(self):
        if not self._n:
            return EMPTY
        _, h, n = self._groups[-1 if self._first else 0]
        size = min(self._n, self._size)
        return _window_vote(self._h-h, size, h, n, size - (self._n-n))


class TemporalHistory:
    """Same local evidence with three horizons. No task labels or actions."""
    def __init__(self):
        self._prior = ResolvedHistory()
        self._cells = {}

    def receive(self, at, org, signature, positive):
        self._prior.receive(at, org, signature, (), positive)
        cell = (org, signature)
        if cell not in self._cells:
            self._cells[cell] = (Window(first=True), Window())
        for window in self._cells[cell]:
            window.add(at, positive)

    def observe(self, at, org, signature, *, complete):
        _, base, _, _ = self._prior.observe(at, org, signature, (), complete=complete)
        if complete is not True:
            return (EMPTY,)*3
        cell = self._cells.get((org, signature))
        if cell is None:
            return (base,)*3
        return base, cell[0].vote(), cell[1].vote()
