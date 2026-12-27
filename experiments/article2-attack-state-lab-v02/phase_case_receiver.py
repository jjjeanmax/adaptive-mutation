"""Passive context for analyst-reviewed incidents, never a q0..q5 label.

Only earlier, independently resolved cases may be supplied. The caller
serializes one clock and never inserts a target into the reference cases.
Receiver attributes are opaque values bound to a specific signal row.
"""
from typing import NamedTuple

from phase_case_resolution import BOTH, ResolvedHistory, Vote, vote


class Comparison(NamedTuple):
    local: Vote
    detailed: Vote
    local_counts: tuple
    matched_counts: tuple


def adjusted(base, local, matched, *, complete):
    """Shrink the probability only. Strict decisions require direct support."""
    if complete is not True:
        return Vote(base.hits, base.total, BOTH, BOTH)
    if matched == local:
        return base
    h, n = matched
    direct = vote(h, n)
    return Vote(h * base.total + 8 * base.hits, (n + 8) * base.total,
                direct.plain, direct.stable)


class ReceiverHistory:
    def __init__(self):
        self._base = ResolvedHistory()
        self._local = {}
        self._detailed = {}

    @staticmethod
    def _index(org, signal, receiver):
        if (type(org) is not int or org < 0 or type(signal) is not tuple
                or not signal or type(receiver) is not tuple or not receiver):
            raise ValueError("invalid scope")
        return (org, signal), (org, signal, receiver)

    def receive(self, at, org, signal, receiver, positive):
        key, detail = self._index(org, signal, receiver)
        hash(detail)
        self._base.receive(at, org, signal, (), positive)
        for mapping, index in ((self._local, key), (self._detailed, detail)):
            row = mapping.setdefault(index, [0, 0])
            row[0] += positive
            row[1] += 1

    def observe(self, at, org, signal, receiver, *, complete):
        valid = complete is True and type(receiver) is tuple and bool(receiver)
        key, detail = self._index(org, signal, receiver if valid else ("missing",))
        base = self._base.observe(at, org, signal, (), complete=True)[1]
        local = tuple(self._local.get(key, (0, 0)))
        matched = tuple(self._detailed.get(detail, (0, 0))) if valid else (0, 0)
        return Comparison(base, adjusted(base, local, matched, complete=valid),
                          local, matched)
