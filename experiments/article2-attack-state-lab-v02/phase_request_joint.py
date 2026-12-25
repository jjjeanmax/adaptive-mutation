"""Event-time readout of an already delivered passive stream estimate.

All times are nonnegative integer nanoseconds on the same origin. One
instance per trusted stream. The caller supplies only delivered snapshots
and local predictions, never a client identifier or an outcome.
"""
from typing import NamedTuple

UNKNOWN = 6
MAX_AGE = 250_000_000
COLUMNS = ('local', 'strict', 'prior', 'ordinary', 'veto', 'fallback')


class Snapshot(NamedTuple):
    cut: int
    ready: int
    strict: int
    prior: int
    ordinary: int


def bounded(i, top):
    return type(i) is int and 0 <= i <= top


class Joint:
    """A newer unknown invalidates earlier evidence. Do not revive stale evidence."""

    def __init__(self):
        self.last = None
        self.at = -1
        self.valid = True

    def publish(self, snap):
        prev = self.last
        if not (self.valid and type(snap) is Snapshot and
                type(snap.cut) is int and type(snap.ready) is int and
                0 <= snap.cut < snap.ready and snap.ready >= self.at and
                (prev is None or (prev.cut < snap.cut and prev.ready < snap.ready)) and
                all(bounded(x, UNKNOWN) for x in snap[2:])):
            self.valid = False
            self.last = None
            return
        self.last = snap

    def read(self, at, line, local):
        """Use only cuts delivered strictly before this local registration."""
        if not (self.valid and type(at) is int and at >= 0 and at >= self.at and
                bounded(line, 2) and bounded(local, UNKNOWN)):
            self.valid = False
            return 2, (UNKNOWN,)*len(COLUMNS)
        self.at = at
        last = self.last
        if last is None or at <= last.ready or at-last.cut >= MAX_AGE:
            strict = prior = ordinary = UNKNOWN
        else:
            strict, prior, ordinary = last[2:]
        veto = ordinary if local in (ordinary, UNKNOWN) else UNKNOWN
        fallback = local if ordinary == UNKNOWN else veto
        return line, (local, strict, prior, ordinary, veto, fallback)
