"""Passive context for an incident, restricted to earlier reviewed cases.

This component never supplies a q0..q5 label. Times must be from the same
clock. A receipt must refer to a *different*, already reviewed case and be
added exactly once by the caller. Batch equal-time observations before
incorporating simultaneous receipts. This is not a decision to intervene.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_case_context import verdict, BOTH


class Vote(NamedTuple):
    hits: int
    total: int
    plain: int
    stable: int


@lru_cache(maxsize=16384)
def _vote(hits, n):
    # For a fixed n, replacing a single label gives the extreme rates.
    # Adding/deleting one cannot push them farther. Empty evidence gives BOTH.
    plain = verdict(hits, n)
    stable = (plain | verdict(max(0, hits-1), n) |
              verdict(min(n, hits+1), n)) if n else BOTH
    return Vote(hits, n, plain, stable)


def vote(hits, n):
    if type(n) is not int or type(hits) is not int or not 0 <= hits <= n:
        raise ValueError('invalid population')
    return _vote(hits, n)


def _unknown(prior):
    return Vote(prior.hits, prior.total, BOTH, BOTH)


EMPTY = Vote(1, 2, BOTH, BOTH)


class ResolvedHistory:
    """One clock, three projections. Only identifiers for equality, no labels in queries."""

    def __init__(self):
        self._global = {}
        self._local = {}
        self._linked = {}
        self._last = -1
        self._looked = -1

    @staticmethod
    def _address(at, org, signature, objects):
        if (type(at) is not int or at < 0 or type(org) is not int or org < 0 or
                type(signature) is not tuple or not signature or type(objects) is not tuple):
            raise ValueError('invalid frame')
        return (org, signature), (org, signature, objects)

    def receive(self, at, org, signature, objects, positive):
        local, linked = self._address(at, org, signature, objects)
        if type(positive) is not bool or at < max(self._last, self._looked):
            raise ValueError('malformed grade or out-of-order receipt')
        self._last = at
        for table, key in ((self._global, signature), (self._local, local),
                           (self._linked, linked)):
            if table is self._linked and not objects:
                continue
            row = table.setdefault(key, [0, 0])
            row[0] += positive
            row[1] += 1

    def observe(self, at, org, signature, objects, *, complete):
        """Other orgs, local signal, exact local match only, matched else local."""
        local, linked = self._address(at, org, signature, objects)
        if at <= self._last or at < self._looked:
            raise ValueError('future receipt visible or rewind')
        self._looked = at
        if complete is not True:
            return (EMPTY,)*4
        h, n = self._global.get(signature, (0, 0))
        a, b = self._local.get(local, (0, 0))
        outer = vote(h-a, n-b) if n>b else EMPTY
        here = vote(a, b) if b else _unknown(outer)
        cell = self._linked.get(linked) if objects else None
        if not cell:
            return outer, here, _unknown(here), here
        exact = vote(*cell)
        return outer, here, exact, exact
