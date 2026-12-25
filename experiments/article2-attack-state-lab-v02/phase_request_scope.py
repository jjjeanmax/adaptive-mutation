"""Laboratory evidence sets for the three archived two-column exercise designs.

These are hypotheses about a teaching assignment, never an incident verdict.
History assumes one common design for two scoped tasks in a single session.
"""
from typing import NamedTuple

ALL = 63
DOMAIN = 41  # q0, q3, q5 only
NAMES = ('force','independent','session')


class Result(NamedTuple):
    forced: int
    independent: int
    session: int


class Scope:
    def __init__(self):
        self.last = -1
        self.seen = {}
        self.valid = True

    def update(self, slot, version, change, ready, tick):
        """One strictly prior, already verified observation per operation."""
        if not (self.valid and type(slot) is int and slot in (0,1) and
                type(version) is int and version in (1,2) and
                type(change) is int and change in (0,3,5) and
                type(ready) is int and type(tick) is int and
                0 <= ready < tick and tick > self.last and
                (slot,version) not in self.seen and
                (version == 1 or (slot,1) in self.seen)):
            self.valid = False
            return Result(ALL,ALL,ALL)
        self.last = tick
        self.seen[slot,version] = change
        force = 1 << change
        # Hidden additional work can use exactly the agreed columns.
        # An observed deviation might also result from a routine error.
        independent = DOMAIN if change == 0 else force | 1
        # Under the explicitly closed family of laboratory designs, only
        # one allows both an unchanged and a changed operand in a session.
        varied = 0 in self.seen.values() and any(self.seen.values())
        return Result(force, independent, force if varied else independent)
