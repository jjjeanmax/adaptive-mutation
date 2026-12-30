"""Passive inference from committed, feasible choices of one local job.

A colour identifies a possible use of a feature, never a security label.
For an accepted option x and alternative y the assumed loss budget gives
    weight * (y.units - x.units) <= y.cost - x.cost + loss.
Keep the intersection of closed rational intervals. No clock or row number
enters the utility. Only the caller can establish completeness and identity.
"""
from fractions import Fraction
from typing import NamedTuple

ALL = 63
ROUTINE, CATALOG, VALUE = 1, 8, 32
TRIPLE = ROUTINE | CATALOG | VALUE


class Option(NamedTuple):
    cost: int
    catalog: int
    value: int


class Commit(NamedTuple):
    scope: bytes  # one job, attempt, recipient, object version and purpose epoch
    number: int
    received: int  # monotonic local receipt of the actual choice
    offers: tuple
    accepted: frozenset  # receiver's still active subset, bound to this offer list
    chosen: int


def natural(n):
    return type(n) is int and n >= 0


def valid(c):
    return (type(c) is Commit and type(c.scope) is bytes and c.scope
            and natural(c.number) and natural(c.received)
            and type(c.offers) is tuple and 1 <= len(c.offers) <= 64
            and all(type(o) is Option and all(map(natural, o)) for o in c.offers)
            and type(c.accepted) is frozenset
            and all(natural(i) and i < len(c.offers) for i in c.accepted)
            and natural(c.chosen) and c.chosen in c.accepted)


def feasible(c, axis, loss):
    """Empty interval returns None. Axis zero means no optional demand."""
    lo, hi = 1, 8
    selected = c.offers[c.chosen]
    for i in c.accepted:
        alt = c.offers[i]
        slope = (alt[axis] - selected[axis]) if axis else 0
        bound = alt.cost - selected.cost + loss
        if slope > 0:
            hi = min(hi, Fraction(bound, slope))
        elif slope < 0:
            lo = max(lo, Fraction(bound, slope))
        elif bound < 0:
            return None
        if lo > hi:
            return None
    return lo, hi


def explains(intervals, errors, varying):
    # A single common weight is feasible iff it lies in enough intervals.
    # A simultaneous end and start share a feasible point.
    want = len(intervals) - errors
    kept = [pair for pair in intervals if pair is not None]
    if varying or want <= 0 or len(kept) < want:
        return len(kept) >= want
    if errors == 0:
        return max(a for a, _ in kept) <= min(b for _, b in kept)
    points = [(a, -1) for a, b in kept] + [(b, 1) for a, b in kept]
    depth = 0
    for _, step in sorted(points):
        depth -= step
        if depth >= want:
            return True
    return False


class Estimate(NamedTuple):
    roles: int
    observations: int
    reason: str

    def phases(self, prior=ALL, *, closed_trial=False):
        """Open-world aliasing can only widen a phase estimate.

        Only the artificial three-role trial assumes a known stable objective,
        exhaustive alternatives, correct linkage and a role-to-phase mapping.
        Otherwise preserve both the incoming phases and all use alternatives.
        """
        if not natural(prior) or not 1 <= prior <= ALL:
            return ALL
        if closed_trial is True:
            return self.roles
        return prior | TRIPLE


def infer(history, scope, cutoff, *, errors=0, loss=1, varying=False):
    """Use a bounded tuple of received choices from one unbroken episode.

    An omitted decision carries no constraint. The result is conditional on
    observations being truthful. Invalid or mixed visible inputs fail open
    to all role hypotheses. Equal receipt and cutoff times are not ordered.
    """
    if not (type(scope) is bytes and scope and natural(cutoff)
            and type(history) is tuple and natural(errors) and natural(loss)
            and type(varying) is bool):
        return Estimate(TRIPLE, 0, 'input')
    seen = []
    for c in history:
        if type(c) is not Commit or not natural(c.received):
            return Estimate(TRIPLE, 0, 'clock')
        if c.received >= cutoff:
            continue
        if not valid(c) or c.scope != scope:
            return Estimate(TRIPLE, 0, 'binding')
        if seen and (c.number <= seen[-1].number or c.received < seen[-1].received):
            return Estimate(TRIPLE, 0, 'order')
        seen.append(c)
        if len(seen) > 64:
            return Estimate(TRIPLE, 0, 'capacity')
    if not seen:
        return Estimate(TRIPLE, 0, 'missing')
    result = 0
    for axis, mask in enumerate((ROUTINE, CATALOG, VALUE)):
        intervals = [feasible(c, axis, loss) for c in seen]
        if explains(intervals, errors, varying):
            result |= mask
    return Estimate(result or TRIPLE, len(seen), 'ok' if result else 'inconsistent')
