"""Passive inference from publication aliases on an accepted job.

A channel is not a purpose. 'assumed' is a sensitivity calculation only.
Outputs are masks (bit zero for routine) and never authorize a response.
"""
from typing import NamedTuple

ALL = (1 << 6) - 1
ROUTINE = 1
UNRESOLVED = 3  # bit 0 for primary publication, bit 1 for a reference copy


class Key(NamedTuple):
    worker: int
    task: int
    generation: int
    attempt: int


class Publication(NamedTuple):
    key: Key
    primary: int | None
    reference: int | None


class Decision(NamedTuple):
    origin: int
    possible: int
    assumed: int
    automatic_defender_action_authorized: bool = False


UNKNOWN = Decision(UNRESOLVED, ALL, ALL)


def valid(key):
    return type(key) is Key and all(type(v) is int and v > 0 for v in key)


def decide(book, receipt, alias, operation):
    """Project the eligible origins and keep both roles without a role contract."""
    if (type(book) is not Publication or not valid(book.key) or not valid(receipt)
            or receipt != book.key or type(alias) is not int or alias <= 0):
        return UNKNOWN
    if operation is not None and (type(operation) is not int or not 1 <= operation <= 5):
        return UNKNOWN
    if not all(type(v) is int and v > 0 for v in (book.primary, book.reference)):
        return UNKNOWN
    source = int(alias == book.primary) | (int(alias == book.reference) << 1)
    if not source:
        return UNKNOWN
    incident = ALL ^ ROUTINE if operation is None else 1 << operation
    candidate = (ROUTINE if source & 1 else 0) | (incident if source & 2 else 0)
    return Decision(source, ROUTINE | incident, candidate)


class Ledger:
    """One local, serial, complete stream per worker and task.

    An owner issues a strictly newer attempt or generation after withdrawal.
    Repeated, older or cross-worker events cannot deliver a usable verdict.
    Missing withdrawal or false attribution is not detectable here.
    """
    def __init__(self):
        self._book = None
        self._live = False
        self._claim = None
        self._decision = UNKNOWN

    def publish(self, book):
        if type(book) is not Publication or not valid(book.key):
            raise ValueError('publication')
        if self._book is not None:
            a, b = self._book.key, book.key
            if a[:2] != b[:2] or b[2:] <= a[2:]:
                raise ValueError('stale or foreign publication')
        self._book, self._live = book, True
        self._claim, self._decision = None, UNKNOWN

    def cancel(self, key):
        if not valid(key) or self._book is None or self._book.key != key:
            return False
        self._live = False
        self._decision = UNKNOWN
        return True

    def accept(self, key, alias, operation):
        if not self._live or not valid(key) or key != self._book.key:
            return UNKNOWN
        if self._claim is not None:
            # Delivery duplicated, including a possible conflict for this attempt.
            self.cancel(key)
            return UNKNOWN
        self._claim = (alias, operation)
        self._decision = decide(self._book, key, alias, operation)
        return self._decision

    def current(self, key):
        if not self._live or not valid(key) or self._book.key != key:
            return UNKNOWN
        return self._decision
