"""Estimate use under explicit scope, coverage, and finality assumptions.

A line has two separately enrolled principals. The scheduler binds the
current column and outstanding delivery handles, not the recipient's
intent. Reports for the conditional phase model stay in shadow mode.
"""
from typing import NamedTuple

ALL = 63
NAMES = ("fields", "shared", "scoped", "cautious", "open")
NONE = ((ALL,)*len(NAMES), -1)
LIMIT = 250_000_000


class Scope(NamedTuple):
    session: int
    generation: int
    document: int
    revision: int


class Permit(NamedTuple):
    scope: Scope
    requested: int
    primary: int
    allowed: frozenset


class Waiters(NamedTuple):
    scope: Scope
    primary: int
    main: object
    other: int
    pending: object
    complete: bool


def positive(v):
    return type(v) is int and v > 0


def bind(scope, permit, waiters, previous):
    """Call at registration before the scheduler starts column binding.

    All operands are immutable except the opaque future objects. Compare
    those by identity. The broker owns them for the duration of a call.
    Missing authorization information must not be encoded as denial.
    """
    if (type(scope) is not Scope or not all(positive(x) for x in scope)
            or type(previous) is not Scope or not all(positive(x) for x in previous)
            or previous.session != scope.session or previous.generation+1 != scope.generation
            or type(permit) is not Permit or type(waiters) is not Waiters
            or type(permit.scope) is not Scope or not all(positive(x) for x in permit.scope)
            or type(waiters.scope) is not Scope or not all(positive(x) for x in waiters.scope)
            or scope != permit.scope or scope != waiters.scope
            or type(permit.requested) is not int or permit.requested not in (0,3,5)
            or type(permit.allowed) is not frozenset or not all(positive(x) for x in permit.allowed)
            or not positive(permit.primary) or not positive(waiters.primary)
            or permit.primary != waiters.primary or permit.primary not in permit.allowed
            or not positive(waiters.other) or waiters.other == permit.primary
            or waiters.main is None or waiters.pending is None or waiters.complete is not True):
        return None
    return Bound(scope, permit.requested, waiters.main, waiters.other,
                 waiters.pending is waiters.main, waiters.other in permit.allowed)


class Bound(NamedTuple):
    scope: Scope
    requested: int
    handle: object
    other: int
    shared: bool
    allowed: bool


def predict(bound, scope, handle, column, start, now):
    """Use only the current authenticated column and live subscription.

    The caller owns an epoch-sealed pair of future bindings. Endpoint
    renewal, observer loss and edits invalidate the corresponding Bound.
    No action is authorized by any output. The last mask never relies on
    an asserted relationship between entitlement and incident intent.
    """
    if (type(bound) is not Bound or type(scope) is not Scope
            or type(bound.scope) is not Scope or not all(positive(x) for x in scope)
            or not all(positive(x) for x in bound.scope)
            or type(bound.requested) is not int or bound.requested not in (0,3,5)
            or type(bound.shared) is not bool or type(bound.allowed) is not bool
            or not positive(bound.other) or handle is None
            or bound.scope != scope or bound.handle is not handle
            or type(column) is not int or column not in (3,5)
            or not positive(start) or not positive(now) or not start <= now < start+LIMIT):
        return NONE
    role = 1 << column
    flag = int(bound.shared and not bound.allowed)
    return ((1 if bound.requested == column else role,
             role if bound.shared else 1,
             role if flag else 1,
             1 | role if bound.shared else 1,
             ALL), flag)


class Receiver:
    """Single scheduler thread. Consume at most one claim per generation."""

    def __init__(self):
        self.last = None
        self.registered = None

    def accept(self, scope, report, clock):
        got = clock()
        if (type(scope) is not Scope or not all(positive(x) for x in scope)
                or self.last is not None and (scope.session != self.last.session
                                              or scope.generation != self.last.generation + 1)):
            self.registered = None
            raise ValueError("unexpected generation")
        self.last = scope
        self.registered = (scope, report)
        return got, clock()
