"""Temporal support for one action. No incident labels, grants or active control.

A scope is a bound task, attempt, operation and resource (not just the user).
A snapshot contains all alternatives a trusted adapter could verify. Its
completeness and coverage must refer to the SAME version and time domain.
Only the calling application can attest to provenance or an absent basis.
"""
from typing import NamedTuple

from phase_publication_origin import Key, valid, ALL

SUPPORTED, UNSUPPORTED, UNCERTAIN = 1, 2, 3


class Scope(NamedTuple):
    key: Key
    operation: int
    resource: int


class Span(NamedTuple):
    """Integer timestamps. Inclusive uncertainty for an instant."""
    first: int
    last: int


class Basis(NamedTuple):
    scope: Scope
    start: Span
    stop: Span  # half-open entitlement [start, stop)
    received: int  # arrival of this entire version


class Census(NamedTuple):
    scope: Scope
    covered: Span             # inclusive times examined by the source
    received: int
    alternatives: tuple[Basis, ...]
    exhaustive: bool           # absence can be tested only if true
    expected: int              # size announced by trusted manifest, not eventual arrivals


class Projection(NamedTuple):
    support: int
    phases: int
    automatic_defender_action_authorized: bool = False


def tick(x):
    return type(x) is int and x >= 0


def _span(x):
    return type(x) is Span and tick(x.first) and tick(x.last) and x.first <= x.last


def _scope(s):
    return (type(s) is Scope and valid(s.key) and tick(s.operation)
            and s.operation > 0 and tick(s.resource) and s.resource > 0)


def coverage(scope, when, cutoff, census):
    """Union of independent alternative bases, conditional on reliable positives.

    At least one strictly earlier positive suffices to establish support for
    a time, even in an incomplete inventory. A lost basis is never a negative.
    Both effective and availability time are checked. Do not mix clock domains.
    """
    if not (_scope(scope) and _span(when) and tick(cutoff)
            and type(census) is Census and _scope(census.scope) and scope == census.scope
            and type(census.exhaustive) is bool and type(census.alternatives) is tuple
            and _span(census.covered) and census.covered.first <= when.first
            and census.covered.last >= when.last
            and tick(census.expected)
            and tick(census.received) and census.received < cutoff):
        return UNCERTAIN
    certain = []
    absent = census.exhaustive
    seen = set()
    for b in census.alternatives:
        if not (type(b) is Basis and tick(b.received)):
            return UNCERTAIN
        if b.received >= cutoff:
            continue
        if not (_scope(b.scope) and b.scope == scope and _span(b.start) and _span(b.stop)
                and b.start.last < b.stop.first):
            return UNCERTAIN
        seen.add((b.start, b.stop))
        if b.start.first <= when.last and when.first < b.stop.last:
            absent = False
        certain.append((b.start.last, b.stop.first))
    # The caller binds the advertised number of distinct windows to the
    # same frozen generation. A retransmission cannot fill an absent slot.
    if len(seen) > census.expected:
        return UNCERTAIN
    absent = absent and len(seen) == census.expected
    cursor = when.first
    for start, stop in sorted(certain):
        if start > cursor:
            break
        cursor = max(stop, cursor)
        if cursor > when.last:
            return SUPPORTED
    return UNSUPPORTED if absent else UNCERTAIN


def project(scope, when, cutoff, census, prior, conditional):
    """Retain a narrower inference only if its prerequisite holds throughout.

    prior is the unconditional six-phase mask. conditional is provided by an
    independent phase estimator whose *additional* premise is coverage.
    Support is not proof of q0. Missing support never implies an incident.
    """
    state = coverage(scope, when, cutoff, census)
    if type(prior) is not int or not 1 <= prior <= ALL:
        return Projection(state, ALL)
    if (state != SUPPORTED or type(conditional) is not int
            or not 1 <= conditional <= ALL or prior & conditional != conditional):
        return Projection(state, prior)
    return Projection(state, conditional)
