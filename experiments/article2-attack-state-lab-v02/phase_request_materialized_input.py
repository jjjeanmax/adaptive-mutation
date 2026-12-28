"""Passive check of a retry against the receiver's prior materialized input.

The adapter independently binds a live required input to the current request.
The scope is stable across attempts. A revision starts empty, admits serial
attempts and closes on the first commit. A reset requires a fresh revision.
The receiver records insertion atomically with the calculation. A rollback
needs a positive record of abort. 'ack_lost' requires both a commit and an
independently observed failure to deliver its acknowledgement before retry.
Silence alone establishes neither. Entry.at is when the outcome was known
at source. Every received time is on the same monotonic clock.

The adapter attests a complete, immutable prefix held current through cut,
including integrity of the revision and the absence of concurrent writers.
A time limit alone cannot establish completeness. The observed execution
state supplies no permission, attribution or independent phase label.
"""
from typing import NamedTuple


class Entry(NamedTuple):
    scope: tuple  # session, task, logical input, object, version, recipient
    revision: int
    number: int
    attempt: str
    outcome: str
    at: int
    received: int


class Ledger(NamedTuple):
    scope: tuple
    revision: int
    received: int
    expires: int
    complete: bool
    entries: tuple


class Retry(NamedTuple):
    scope: tuple
    revision: int
    attempt: str
    at: int
    received: int


class Check(NamedTuple):
    status: str
    mask: int


def _nat(x):
    return type(x) is int and x >= 0


def _name(x):
    return type(x) is str and bool(x.strip())


def _bound(x):
    return (type(x.scope) is tuple and len(x.scope) == 6
            and all(map(_name, x.scope)) and _nat(x.revision))


def compare(ledger, current, cut, mask):
    """Only add q0 for an observed reason to retry. Never remove any phase."""
    if not (_nat(mask) and 1 <= mask <= 63):
        return Check('unknown', 63)
    unknown = Check('unknown', mask)
    if not (type(ledger) is Ledger and type(current) is Retry
            and _bound(ledger) and _bound(current) and _name(current.attempt)
            and ledger.complete is True and type(ledger.entries) is tuple
            and ledger.entries and ledger.revision == current.revision
            and all(map(_nat, (cut, ledger.received, ledger.expires,
                               current.at, current.received)))
            and ledger.received < cut < ledger.expires
            and current.at <= current.received < cut):
        return unknown

    attempts = {current.attempt}
    foreign = ledger.scope != current.scope
    last = -1
    for number, entry in enumerate(ledger.entries, 1):
        if not (type(entry) is Entry and _bound(entry)
                and entry.revision == current.revision
                and _nat(entry.number) and entry.number == number
                and _name(entry.attempt) and entry.attempt not in attempts
                and _nat(entry.at) and _nat(entry.received)
                and last < entry.at < current.at
                and entry.at <= entry.received <= ledger.received
                and type(entry.outcome) is str
                and entry.outcome in ('rollback', 'commit', 'ack_lost')
                and (entry.outcome == 'rollback' or number == len(ledger.entries))):
            return unknown
        foreign |= entry.scope != current.scope
        attempts.add(entry.attempt)
        last = entry.at

    if foreign:
        return Check('foreign', mask)
    outcome = ledger.entries[-1].outcome
    if outcome == 'commit':
        return Check('restored' if len(ledger.entries) > 1 else 'committed', mask)
    return Check(outcome, mask | 1)
