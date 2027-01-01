"""Passive per-command estimate for a service with explicit route selection.

The service may use the origin despite a current copy, or permit a stale copy.
It must consume each ticket atomically, issue monotonically increasing generations
and communicate each refusal. This observer is not the gate and cannot authorize
a read. A trusted, ordered conversation is required.
"""
from typing import NamedTuple
from phase_early_assignment437 import Binding, valid, validate, ALL
from phase_read_path437 import SOURCE, COPY


class Ticket(NamedTuple):
    binding: Binding
    origin: int
    replica: int
    route: int


def acceptable(ticket):
    return (type(ticket) is Ticket and valid(ticket.binding)
            and type(ticket.origin) is int and type(ticket.replica) is int
            and 0 < ticket.replica <= ticket.origin
            and type(ticket.route) is int and ticket.route in (SOURCE, COPY))


class Estimate(NamedTuple):
    ticket: Ticket
    mask: object  # None for a copy. No inference about an origin read.


class Route:
    """One conversation, one final outcome. A refused attempt can be replaced."""
    def __init__(self, table, entries, preview):
        validate(entries)
        if type(preview) is not bool:
            raise ValueError('preview')
        self._catalog = {(s,v,o): h for s,v,o,h in entries}
        self._table = table
        self._preview = preview
        self._closed = False
        self._last = None
        self._waiting = None

    def _infer(self, ticket):
        b = ticket.binding
        if ticket.route == COPY:
            return Estimate(ticket, None)
        history = self._catalog[b.step,b.revision,b.owner]
        mask = self._table.get((history,b.operation), ALL)
        if type(mask) is not int or not 1 <= mask <= ALL:
            raise ValueError('mask')
        return Estimate(ticket, mask)

    def start(self, ticket):
        """Called after the requester has dispatched this ticket."""
        if self._closed or self._waiting is not None or not acceptable(ticket):
            raise ValueError('attempt')
        b = ticket.binding
        if (b.step,b.revision,b.owner) not in self._catalog:
            raise ValueError('unbound')
        old = self._last
        if old is not None and (b.command != old.command or b.operation != old.operation
                                or b.generation <= old.generation):
            raise ValueError('replacement')
        initial = self._infer(ticket) if self._preview else None
        self._last = b
        self._waiting = (ticket,initial)
        return initial

    def finish(self, accepted):
        """A refusal (None) invalidates all forecasts for this attempt.

        A positive mismatch terminates the conversation without an answer.
        A terminal cancellation must be followed by close().
        """
        if self._waiting is None or self._closed:
            return None
        expected,initial = self._waiting
        self._waiting = None
        if accepted is None:
            return None
        self._closed = True
        if not acceptable(accepted) or accepted != expected:
            return None
        return initial if self._preview else self._infer(accepted)

    def close(self):
        self._closed = True
        self._waiting = None
