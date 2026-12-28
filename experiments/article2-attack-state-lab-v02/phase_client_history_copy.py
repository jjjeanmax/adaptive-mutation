"""Passive redundancy on an ordered two-line client event stream.

An authenticated adapter supplies the scope, clock and completeness of the
source, as in phase_request_arrival. Delivery can lose whole envelopes. A
copy is not a second witness. One sender/receiver per finite observation
session, unique operation IDs and no binding reuse in that session.
"""
from typing import NamedTuple

from phase_request_arrival import Call, Result, Seen
from phase_request_history import key
from phase_request_outcome_history import Note


class Envelope(NamedTuple):
    row: Note
    copy: Note | None


def _original(n):
    return (type(n) is Note and key(n.token) and key(n.before) and key(n.after)
            and type(n.ok) is bool and type(n.returned) is int
            and type(n.received) is int and n.received == n.returned >= 0)


class Sender:
    """Encode a row immediately. There is no input for loss or future calls."""
    def __init__(self, mode):
        if mode not in ('opening', 'previous'):
            raise ValueError('copy policy')
        self.mode = mode
        self._active = {}
        self._retired = set()
        self._tokens = set()
        self._last = -1

    def send(self, n):
        if (not _original(n) or n.returned < self._last or n.token in self._tokens
                or n.before in self._retired or n.after in self._retired
                or (n.before != n.after and n.after in self._active)
                or (n.before not in self._active and len(self._active) >= 2)):
            raise ValueError('invalid client history')
        self._tokens.add(n.token)
        self._last = n.returned
        if n.before != n.after:
            self._retired.add(n.before)
            self._active.pop(n.before, None)
        prev = self._active.get(n.after)
        if prev is None or self.mode == 'previous':
            self._active[n.after] = n
        return Envelope(n, prev if prev and prev.returned < n.returned else None)


class Closed(NamedTuple):
    before: str
    after: str
    issued: int
    ok: bool | None
    opening: str
    previous: str | None


class Receiver:
    """Check service agreement before issuing any delayed copy once.

    Supply close() only AFTER scoring the corresponding operation. Call
    release() on the first arrival at a new tick. The adapter must discard
    the receiver and abstain for the session on any ValueError.
    """
    def __init__(self, mode):
        if mode not in ('opening', 'previous'):
            raise ValueError('copy policy')
        self.mode = mode
        self._ledger = {}
        self._active = {}
        self._retired = set()
        self._delivered = {}
        self._last = self._last_close = self._arrival = -1
        self.recovered = 0

    def close(self, at, q, result):
        if (type(at) is not int or at < 0 or at < max(self._last_close, self._arrival)
                or type(q) is not Call or type(result) is not Result
                or not key(q.token) or not key(q.before) or not key(result.after)
                or q.token != result.token or q.token in self._ledger
                or q.before in self._retired or result.after in self._retired
                or (result.status is not None and
                    (type(result.status) is not int or not 100 <= result.status <= 599))
                or (q.before != result.after and result.after in self._active)
                or (q.before not in self._active and len(self._active) >= 2)):
            raise ValueError('invalid service closure')
        if q.before != result.after:
            self._retired.add(q.before)
            self._active.pop(q.before, None)
        opening, previous = self._active.get(result.after, (q.token, None))
        self._active[result.after] = opening, q.token
        ok = None if result.status is None else 200 <= result.status < 300
        self._ledger[q.token] = Closed(q.before, result.after, at, ok, opening, previous)
        self._last_close = at

    def _checked(self, n):
        if not _original(n):
            raise ValueError('invalid report')
        slot = self._ledger.get(n.token)
        if (slot is None or slot.before != n.before or slot.after != n.after
                or slot.issued > n.returned or slot.ok not in (None, n.ok)
                or self._delivered.get(n.token, n) != n):
            raise ValueError('unmatched report')
        return slot

    def release(self, at, batch):
        if type(at) is not int or at <= max(self._arrival, self._last_close) or type(batch) is not tuple:
            raise ValueError('invalid intake tick')
        staged = {}
        notes = []
        last = self._last
        recovered = 0
        for envelope in batch:
            if type(envelope) is not Envelope:
                raise ValueError('invalid envelope')
            n, extra = envelope
            slot = self._checked(n)
            if (not max(last, self._arrival) <= n.received < at or n.token in self._delivered
                    or n.token in staged):
                raise ValueError('invalid delivery order')
            if extra is not None:
                self._checked(extra)
                expected = slot.opening if self.mode == 'opening' else slot.previous
                if (extra.token != expected or extra.token == n.token
                        or extra.after != n.before or n.before != n.after
                        or not extra.returned < n.returned
                        or staged.get(extra.token, extra) != extra):
                    raise ValueError('invalid historical copy')
                if extra.token not in self._delivered and extra.token not in staged:
                    staged[extra.token] = extra
                    notes.append(extra._replace(received=n.received))
                    recovered += 1
            staged[n.token] = n
            notes.append(n)
            last = n.received
        self._delivered.update(staged)
        self.recovered += recovered
        self._last = last
        self._arrival = at
        return tuple(Seen(x.token, x.after, x.returned) for x in notes), tuple(notes)
