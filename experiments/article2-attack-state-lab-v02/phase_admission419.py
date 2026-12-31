"""Passive in-process receiver for an immutable admission and a bounded SELECT.

Only an owner can supply the live identity. A proposal is never evidence.
A generation describes the executor, statement, policy and schema together.
The optional toy catalogue cannot confer incident or benign status.
"""
from typing import NamedTuple

from phase_delivery418 import UNKNOWN, Projection

ALL = 63
ROUTINE, CASE = 1, 62


class Ticket(NamedTuple):
    executor: object
    statement: object
    generation: int
    restricted: int


class Observation:
    """One trusted registration. No independent substitution of its fields."""
    __slots__ = ('ticket', 'projection', 'expected_revision')

    def __init__(self, ticket, model, revision):
        if (type(ticket) is not Ticket or ticket.statement is None or ticket.executor is None
                or type(ticket.generation) is not int or ticket.generation < 0
                or type(ticket.restricted) is not int or ticket.restricted not in (1, 2, 4)
                or type(revision) is not int or revision < 0):
            raise ValueError('invalid registration')
        object.__setattr__(self, 'ticket', ticket)
        object.__setattr__(self, 'projection', Projection(
            ticket.statement, ticket.generation, model, ticket.restricted))
        object.__setattr__(self, 'expected_revision', revision)

    def __setattr__(self, key, value):
        raise AttributeError('registration is immutable')

    def __delattr__(self, key):
        raise AttributeError('registration is immutable')


class Answer(NamedTuple):
    composition: tuple | None
    scope: int
    conditional: int
    unlinked: int
    phases: int = ALL
    authorized: bool = False


EMPTY = Answer(None, 3, ALL, ALL)


def project(ticket, model, revision):
    try:
        return Observation(ticket, model, revision)
    except ValueError:
        return None


def catalogue(delivery, targets, context):
    """Two *conditional* exercise mechanisms, with a known schema.

    targets is the pair of combined field masks defining link and object.
    Unrecognised values do not narrow the phase set. No context is derived
    from a plan, matching authorisation, or absence of an incident record.
    """
    if delivery is UNKNOWN or delivery.support is None:
        return EMPTY
    phases = ALL
    unlinked = ALL
    if (type(targets) is tuple and len(targets) == 2 and targets[0] != targets[1]
            and all(type(m) is int and m in (3, 5, 6) for m in targets)):
        mask = 0
        for _, observed in delivery.support:
            if observed not in targets:
                mask = ALL
                break
            mask |= 8 if observed == targets[0] else 32
        if mask and mask != ALL:
            unlinked = mask | ROUTINE
            phases = unlinked
            if type(context) is int and context == ROUTINE:
                phases = ROUTINE
            elif type(context) is int and context == CASE:
                phases = mask
    return Answer(delivery.support, delivery.outside, phases, unlinked)


class Receiver:
    """One reader. Admission object identity is unique and never recycled.

    This compares the admitted version with an owner's independent reference
    at dequeue. Storage can be this small because one operation is processed
    synchronously and the next admission cannot start until it finishes.
    """
    __slots__ = ('_active', '_live', '_revision', '_table', '_targets', '_context', '_branch')

    def __init__(self):
        self.close()

    def close(self):
        self._active = self._live = self._revision = self._table = None
        self._targets = self._context = self._branch = None

    def begin(self, admission, live, revision, record, targets=None, context=None, *, branch=None):
        self.close()
        if (admission is None or type(live) is not Ticket or type(record) is not Observation
                or type(record.projection) is not Projection or type(revision) is not int
                or type(record.expected_revision) is not int or revision < 0
                or record.expected_revision != revision or record.ticket is not live):
            return EMPTY
        self._active, self._live, self._revision = admission, live, revision
        self._table, self._targets, self._context = record.projection, targets, context
        return self.resolve(admission, live, revision, branch)

    def resolve(self, admission, live, revision, branch):
        if (self._table is None or admission is not self._active or live is not self._live
                or type(revision) is not int or revision != self._revision):
            self.close()
            return EMPTY
        if self._branch is not None and (type(branch) is not int or branch != self._branch):
            self.close()
            return EMPTY
        self._branch = branch
        result = self._table.observe(live.statement, live.generation, branch)
        if result is UNKNOWN:
            self.close()
            return EMPTY
        return catalogue(result, self._targets, self._context)
