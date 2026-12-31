"""Passive projection of a receiver's reservation onto separately attested roots.

The publisher, receiver and adjudicator must be independently authenticated by
the caller. No timing, identity or exclusivity claim can be verified here.
The scope result never suppresses a possible phase or authorizes an action.
"""
from typing import NamedTuple

from phase_publication_origin import Key, valid, ALL, ROUTINE

INSIDE, OUTSIDE, UNDECIDED = 1, 2, 3


class Scope(NamedTuple):
    key: Key
    reference: int
    operation: int
    destination: int
    account: int


class Reservation(NamedTuple):
    scope: Scope
    slot: int
    roots: tuple[int, ...]


class Claim(NamedTuple):
    scope: Scope
    slot: int


class Evidence(NamedTuple):
    scope: int                # owner relation
    by_operation: int         # complete operation inventory assumed
    by_reservation: int       # also assumes exhaustive, exclusive root attestations
    by_scope_only: int        # unsafe comparison, never used for inference
    automatic_defender_action_authorized: bool = False


UNKNOWN = Evidence(UNDECIDED, ALL, ALL, ALL)


def positive(v):
    return type(v) is int and v > 0


def well_formed(s):
    return (type(s) is Scope and valid(s.key) and all(positive(v) for v in s[1:])
            and s.operation <= 5)


def prepare(record, allowed, roots):
    """Prepare before use. None indicates unavailable or incomplete evidence.

    'allowed' is a complete snapshot for this version, object and operation.
    'roots' pairs each adjudicated root ID with its incident membership.
    Multiple roots are alternative uses of one opaque receiving slot.
    """
    if (type(record) is not Reservation or not well_formed(record.scope)
            or not positive(record.slot)):
        return None
    s = record.scope
    attack = 1 << s.operation
    possible = ROUTINE | attack
    membership = UNDECIDED
    if type(allowed) is tuple and all(well_formed(a) and a[:3] == s[:3] for a in allowed):
        membership = INSIDE if s in allowed else OUTSIDE
    forced = {INSIDE: ROUTINE, OUTSIDE: attack}.get(membership, possible)
    branch = possible
    if (type(record.roots) is tuple and record.roots
            and all(positive(x) for x in record.roots) and type(roots) is tuple
            and all(type(pair) is tuple and len(pair) == 2 and positive(pair[0])
                    and type(pair[1]) is bool for pair in roots)):
        branch = 0
        for root in record.roots:
            flags = [flag for k, flag in roots if k == root]
            if len(flags) != 1:
                branch = possible
                break
            branch |= attack if flags[0] else ROUTINE
    return Claim(s, record.slot), Evidence(membership, possible, branch, forced)


class Observer:
    """Serial, per worker and task. One immutable publication per version.

    Withdrawals advance a high-water mark, even if they precede publication.
    The input claim must come from the authoritative current acceptance log.
    An undelivered cancellation cannot be detected from an old claim alone.
    """
    def __init__(self):
        self.last = None
        self.pending = None
        self.used = False

    def _advance(self, key):
        if not valid(key):
            return False
        if self.last is not None:
            if key[:2] != self.last[:2] or key[2:] < self.last[2:]:
                return False
            if key == self.last:
                self.pending = None
                return False
        self.last, self.pending, self.used = key, None, False
        return True

    def cancel(self, key):
        self._advance(key)

    def publish(self, record, allowed, roots):
        if (type(record) is Reservation and type(record.scope) is Scope
                and self._advance(record.scope.key)):
            self.pending = prepare(record, allowed, roots)

    def accept(self, claim):
        if (type(claim) is not Claim or not well_formed(claim.scope)
                or not positive(claim.slot)):
            return UNKNOWN
        if self.last is None:
            self.cancel(claim.scope.key)
            return UNKNOWN
        if claim.scope.key[:2] != self.last[:2]:
            return UNKNOWN
        if claim.scope.key != self.last:
            if claim.scope.key[2:] > self.last[2:]:
                self.cancel(claim.scope.key)
            return UNKNOWN
        if self.used or self.pending is None:
            return UNKNOWN
        self.used = True
        return self.pending[1] if self.pending[0] == claim else UNKNOWN
