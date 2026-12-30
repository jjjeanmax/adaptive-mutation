"""Passive two-table inference in a trusted, single CPython event loop.

The two automata and their frozen calibration are those of DualSuffix.
The caller never supplies the witness, state, task, rank or future.
"""
import asyncio
from typing import NamedTuple

from phase_request_anonymous import _fork
from phase_request_channel import Outputs, Channel, column, _direct, m


class _Row:
    __slots__ = ('fine', 'methods', 'previous', 'additions')

    def __init__(self, fine, methods, previous, additions):
        self.fine = fine
        self.methods = methods
        self.previous = previous
        self.additions = additions

    def __getitem__(self, col):
        answer, depth, refine = self.fine[col]
        length, q = self.methods[col]
        if q >= 0 and length > depth:
            answer = refine[q]
        if self.previous:
            answer |= self.additions.get((answer, m.OPS[col], *self.previous), 0)
        return answer


class _Rows(NamedTuple):
    exact: tuple
    methods: tuple
    additions: object

    def get(self, key):
        if key is None:
            return None
        a, b, prev = key
        return _Row(self.exact[a], self.methods[b], prev, self.additions)


def factor(source):
    """Compile the two outputs separately. Never build or learn joint states."""
    out = Outputs(source, ())
    decide = source.base.evidence.decide

    def fine(entry, op):
        mask, depth, rare = entry
        if depth < 0 or mask.bit_count() == 1:
            return mask, depth, (mask,) * 6
        return mask, depth, tuple(
            decide(mask, bit | rare, op) if bit & mask else mask
            for bit in (1, 2, 4, 8, 16, 32))

    def broad(entry):
        witness, length, ok = entry
        if ok and witness.bit_count() != 1:
            raise ValueError('non-unique method witness')
        return length, witness.bit_length() - 1 if ok else -1

    out.rows = _Rows(
        tuple(tuple(fine(cell, op) for cell, op in zip(row, m.OPS, strict=True))
              for row in source.exact),
        tuple(tuple(map(broad, row)) for row in source.methods),
        source.tables[-1])
    return out


class Ticket(NamedTuple):
    task: asyncio.Task
    number: int
    mask: int
    operation: int
    reply: asyncio.Future

    def __await__(self):
        return self.reply.__await__()


class Fused(Channel):
    """Use one immutable ticket for both observation and return path.

    As with Channel, the executor cannot yield between inspect and deliver.
    A record with equal fields is not a valid replacement for the original.
    """
    def publish(self, method, op):
        task = asyncio.current_task()
        lane = self._lanes.get(task)
        if lane is None or lane.reply is not None or task.cancelling():
            raise ValueError('unexpected, overlapping or cancelled call')
        idx = column(method, op)
        cursor = lane.cursor
        n = cursor.number
        row = cursor.row
        mask = row[idx] if row is not None else _fork(cursor.stream).issue(n, method, op)
        reply = self._loop.create_future()
        if type(reply) is not asyncio.Future or reply.done() or reply in self._items:
            raise ValueError('fresh channel required')
        ticket = Ticket(task, n, mask, idx, reply)
        self._items[reply] = lane
        lane.reply = ticket
        return ticket, ticket

    def _active(self, ticket):
        self._here()
        if type(ticket) is not Ticket or type(ticket.reply) is not asyncio.Future:
            raise ValueError('invalid channel')
        lane = self._items.get(ticket.reply)
        return lane if lane is not None and lane.reply is ticket else None

    def inspect(self, ticket, method, op):
        lane = self._active(ticket)
        if lane is None or lane.used:
            return None
        lane.used = True
        if column(method, op) != ticket.operation or not _direct(lane.task, ticket.reply):
            return None
        lane.binding = ticket
        return ticket

    def deliver(self, ticket, estimate, value, *, status=None):
        lane = self._active(ticket)
        if (lane is None or estimate is not ticket or lane.binding is not ticket
                or not _direct(lane.task, ticket.reply)):
            raise ValueError('wrong or obsolete binding')
        if status is not None:
            m._check_status(status)
        cursor = lane.cursor
        op = m.OPS[ticket.operation]
        result = cursor.issue(ticket.number, 'GET' if op in 'GDCRX' else 'POST', op)
        if result != ticket.mask:
            raise RuntimeError('observation changed')
        cursor.finish(status)
        del self._items[ticket.reply]
        lane.clear()
        ticket.reply.set_result(value)

    def discard(self, ticket):
        lane = self._active(ticket)
        if lane is None:
            raise ValueError('unknown channel')
        del self._items[ticket.reply]
        lane.cursor.number += 1
        lane.cursor.row = None
        lane.clear()
        ticket.reply.cancel()
