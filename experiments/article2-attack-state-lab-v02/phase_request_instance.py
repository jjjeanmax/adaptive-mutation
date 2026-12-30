"""Passive two-lane observer. Binding is a trusted dispatch fact, never a phase.

Use a new Observer for every generation. The serial dispatch loop observes
one issue and one result before issuing the next request. Multiple callers
may still await acknowledgement. The transport must report lost observations.
"""
from typing import NamedTuple
from phase_request_paths import Paths, _merge, m


class Verdict(NamedTuple):
    pooled: int
    supported: int
    conservative: int


UNKNOWN = Verdict(m.ALL, m.ALL, m.ALL)


def reconcile(candidate):
    """Preserve a discarded q1 alternative without removing any M hypothesis."""
    deleted, _, union, pooled, _ = candidate
    if pooled == 1 and deleted & 2:
        return Verdict(1, 1 | (union & 2), 3)
    return Verdict(pooled, pooled, pooled)


def select(answer, lane):
    if lane is not None:
        return reconcile(answer.conditional(lane))
    if not answer.left[0]:
        return reconcile(answer.conditional(1))
    if not answer.right[0]:
        return reconcile(answer.conditional(0))
    return Verdict(*(a | b for a, b in zip(reconcile(answer.left),
                                            reconcile(answer.right))))


class Observer(Paths):
    """Refine the possible assignments after a verified receipt.

    'line' is supplied by the receiver of the call, never by the phase model.
    A late confirmation can refine future estimates only.
    """

    def issue(self, at, method, op, *, line=None):
        self._selected = line
        if line is not None:
            if type(line) is not int or line not in (0, 1):
                self.stop('binding')
                return UNKNOWN
            self.states = {pending: pair for pending, pair in self.states.items()
                           if not pending[line]}
            if not self.states:
                self.stop('busy')
                return UNKNOWN
        return select(super().issue(at, method, op), line)

    def finish(self, status, *, confirmed=None):
        if self.reason or self.open is None:
            return self.stop('close')
        line = self._selected
        if confirmed is not None:
            if (type(confirmed) is not int or confirmed not in (0, 1)
                    or line is not None and line != confirmed):
                return self.stop('binding')
            line = confirmed
        if line is None:
            return super().finish(status)
        try:
            entry = (self.serial, m.symbols(self.open, status))
        except ValueError:
            return self.stop('status')
        self.open = None
        new = {}
        for pending, pair in self.states.items():
            if pending[line]:
                continue
            keys = list(pending)
            keys[line] = -1 if status is None else status
            histories = list(pair)
            histories[line] = {(entry,) + h[:m.DEPTH-1] for h in pair[line]}
            if not _merge(new, tuple(keys), *histories, self.capacity):
                return self.stop('capacity')
        return self._accept(new)


class Request(NamedTuple):
    method: str
    op: str
    revision: int
    payload: bytes


class Registry:
    """One-use tickets kept inside a local dispatcher and bound to its channels.

    No remote authentication is provided by an object handle. Calls to this
    registry must be serialized. A ticket may be cancelled, never reassigned.
    """

    def __init__(self):
        self._reserved = {}
        self._active = {}

    def prepare(self, channel, line, expected):
        if type(line) is not int or line not in (0, 1):
            raise ValueError('bad line')
        if channel is None or any(channel is x[0] for x in self._reserved.values()):
            raise ValueError('invalid or pending channel')
        if line in self._active or not self._valid(expected):
            raise ValueError('busy line or invalid input')
        ticket = object()
        self._reserved[ticket] = channel, line, expected
        self._active[line] = ticket
        return ticket

    @staticmethod
    def _valid(r):
        if (type(r) is not Request or type(r.payload) is not bytes
                or type(r.revision) is not int or r.revision < 0
                or type(r.op) is not str):
            return False
        try:
            m.choices(r.method, r.op)
        except ValueError:
            return False
        return True

    def consume(self, channel, ticket, received):
        if type(ticket) is not object:
            return None
        slot = self._reserved.pop(ticket, None)
        if slot is None:
            return None
        transport, line, expected = slot
        del self._active[line]
        if channel is transport and self._valid(received) and received == expected:
            return line
        return None

    def cancel(self, ticket):
        return self.consume(None, ticket, None)
