"""Bounds on the effect of an insert-only sink, not on intent or authorization."""
from typing import NamedTuple


class Effect(NamedTuple):
    required: frozenset
    possible: frozenset

    def outside(self, assigned):
        return Effect(self.required - assigned, self.possible - assigned)

    def category(self):
        return 'some' if self.required else ('unknown' if self.possible else 'none')


def forecast(targets, occupied, absent, *, scope, observed):
    """The caller must hold the same write generation until commit.

    Keys must name full result positions within a versioned destination.
    No inference from counts, keys of other versions or successful access.
    """
    if type(targets) is not frozenset or not targets:
        raise ValueError('expected nonempty frozen keys')
    unknown = Effect(frozenset(), targets)
    if type(scope) is not bytes or not scope or type(observed) is not bytes or scope != observed:
        return unknown
    if type(occupied) is not frozenset or type(absent) is not frozenset:
        return unknown
    if occupied & absent or not (occupied | absent) <= targets:
        return unknown
    return Effect(absent, targets - occupied)
