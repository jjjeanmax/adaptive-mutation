"""Receipt-local lookup for a complete receiver snapshot, before any action.

This optional measurement path requires separate authoritative row counts and
an immutable execution identity from intake. No event authenticates itself.
"""
from typing import NamedTuple

from phase_accepted_use import (Claim, Reservation, prepare, positive, well_formed,
                                Evidence, UNKNOWN)


class Manifest(NamedTuple):
    execution: int
    claim: Claim
    accounts: int
    candidates: int
    adjudications: int


class Receipt(NamedTuple):
    execution: int
    claim: Claim
    charged: int | None


def count_matches(rows, expected):
    return (type(expected) is int and expected >= 0 and type(rows) is tuple
            and len(rows) == expected)


def valid_claim(claim):
    return (type(claim) is Claim and well_formed(claim.scope) and positive(claim.slot))


class Intake:
    """One trusted immutable execution; no sharing of an identifier across jobs."""

    def __init__(self, manifest, reservation, allowed, ledger):
        self._index = {}
        self._used = False
        if (type(manifest) is not Manifest or not positive(manifest.execution)
                or not valid_claim(manifest.claim) or type(reservation) is not Reservation
                or not positive(reservation.slot) or not well_formed(reservation.scope)
                or manifest.claim != Claim(reservation.scope, reservation.slot)):
            return
        if (not count_matches(allowed, manifest.accounts)
                or len(set(a for a in allowed if well_formed(a))) != len(allowed)):
            allowed = None
        complete = (count_matches(reservation.roots, manifest.candidates)
                    and all(positive(r) for r in reservation.roots)
                    and len(set(reservation.roots)) == len(reservation.roots))
        if not complete:
            reservation = reservation._replace(roots=())
        if not count_matches(ledger, manifest.adjudications):
            ledger = None
        if ledger is not None:
            seen = set()
            for item in ledger:
                if (type(item) is not tuple or len(item) != 2 or not positive(item[0])
                        or type(item[1]) is not bool or item[0] in seen):
                    ledger = None
                    break
                seen.add(item[0])
        base = prepare(reservation, allowed, ledger)[1]
        self._id = manifest.execution
        self._claim = manifest.claim
        self._index[None] = base
        for r in reservation.roots:
            self._index[r] = prepare(reservation._replace(roots=(r,)), allowed, ledger)[1]
        self._fallback = (UNKNOWN if complete else
                          Evidence(base.scope, base.by_operation, base.by_operation,
                                   base.by_scope_only))

    def take(self, receipt):
        if (not self._index or self._used or type(receipt) is not Receipt
                or not positive(receipt.execution) or receipt.execution != self._id
                or not valid_claim(receipt.claim) or receipt.claim != self._claim
                or (receipt.charged is not None and not positive(receipt.charged))):
            return UNKNOWN
        self._used = True
        return self._index.get(receipt.charged, self._fallback)
