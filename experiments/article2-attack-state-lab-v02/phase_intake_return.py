"""Passive projection at a trusted, successful one-row commit.

The transaction owner supplies one immutable work context and reads the returned
row only after successful commit. Notification timing and authentication are
caller obligations. No implicit approval on missing or conflicting evidence.
"""
from typing import NamedTuple

from phase_accepted_use import (INSIDE, OUTSIDE, UNDECIDED, UNKNOWN, Evidence,
                                Reservation, Scope, positive, well_formed)


class Snapshot(NamedTuple):
    reservation: Reservation
    allowed: tuple[Scope, ...] | None
    roots: tuple[tuple[int, bool], ...] | None


class Context(NamedTuple):
    execution: int
    original: Snapshot  # authenticated, independent read at the owner


def project(context, observed, committed_row):
    """Call once for the current transaction. No stale cache or prepared index.

    A row identifies the execution, worker, task, generation, attempt, reference,
    operation, receiver, account, slot and the root actually charged. A second
    source supplies the observed snapshot. Only the accessed relation is checked.
    """
    if (type(context) is not Context or type(observed) is not Snapshot
            or type(context.original) is not Snapshot or type(committed_row) is not tuple
            or len(committed_row) != 11 or not positive(context.execution)):
        return UNKNOWN
    original = context.original
    rec = original.reservation
    other = observed.reservation
    if (type(rec) is not Reservation or type(other) is not Reservation
            or not well_formed(rec.scope) or not well_formed(other.scope)
            or not positive(rec.slot) or not positive(other.slot)
            or rec.slot != other.slot or rec.scope != other.scope):
        return UNKNOWN
    s = rec.scope
    if (any(type(x) is not int or x <= 0 for x in committed_row)
            or committed_row[:-1] != (context.execution, *s.key, *s[1:], rec.slot)):
        return UNKNOWN
    root = committed_row[-1]
    result = UNDECIDED
    if (type(original.allowed) is tuple and type(observed.allowed) is tuple
            and observed.allowed == original.allowed
            and all(well_formed(a) and a[:3] == s[:3]
                    for source in (original, observed) for a in source.allowed)):
        result = INSIDE if s in original.allowed else OUTSIDE
    phase = 1 << s.operation
    possible = phase | 1
    conditional = possible
    # Compare copies as ordered immutable records. Reordering cannot create certainty.
    if (type(rec.roots) is tuple and type(other.roots) is tuple and other.roots == rec.roots
            and all(positive(r) for seq in (rec.roots, other.roots) for r in seq)
            and len(set(rec.roots)) == len(rec.roots) and root in rec.roots
            and type(original.roots) is tuple and type(observed.roots) is tuple
            and observed.roots == original.roots
            and all(type(pair) is tuple and len(pair)==2 and positive(pair[0])
                    and type(pair[1]) is bool
                    for source in (original, observed) for pair in source.roots)):
        roles = dict(original.roots)
        if len(roles)==len(original.roots) and set(roles)==set(rec.roots):
            conditional = phase if roles[root] else 1
    return Evidence(result, possible, conditional, possible)
