"""Passive experiment with two completed requests on a stable key.

Input is the same trusted chronological adapter as phase_request_dense.
Only past outcomes enter the observer. No request path, actor, purpose, label,
future response or archive position is used. Even exact matches are not
independent evidence of intent. This module does not enact a decision.
"""
from collections import deque
from dataclasses import dataclass

from phase_request_worker_history import Call, Result, Seen
from phase_request_handler_history import FORWARD, UNKNOWN
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note

GAP = 250_000_000
NONE, EXACT, COINCIDENT, INCOMPLETE = range(4)
ARMS = ('base', 'strict', 'coincident', 'incomplete', 'cautious')


def alternatives(base, signal):
    if type(base) is not int or not 1 <= base <= 63:
        raise ValueError('phase set')
    if type(signal) is not int or not 0 <= signal <= 3:
        raise ValueError('invalid observation')
    if base & 1 or not base & 2 or base == 2 or signal == NONE:
        return (base,) * len(ARMS)
    return (base, 2 if signal == EXACT else base,
            2 if signal in (EXACT, COINCIDENT) else base,
            2 if signal in (EXACT, INCOMPLETE) else base,
            3 if signal == EXACT else base)


@dataclass
class Entry:
    at: int
    q: Call
    result: Result
    seen: Seen | None = None
    note: Note | None = None
    conflict: bool = False

    def confirmed(self, at, ok):
        s, n = self.seen, self.note
        return (not self.conflict and s is not None and n is not None
                and s.after == n.before == n.after == self.q.before
                and self.at <= s.stamp == n.returned <= n.received < at
                and n.ok is ok)


class Monitor:
    """One observer per input stream. Only the last two requests can match."""

    def __init__(self):
        self.by_key = {}
        self.tokens = {}
        self.history = deque()
        self.pending = None
        self.last = -1

    def _discard(self, key):
        for item in self.by_key.pop(key, ()):
            self.tokens.pop(item.q.token, None)

    def issue(self, at, q, receipts, notes, change):
        if self.pending is not None or type(at) is not int or at < self.last:
            raise ValueError('input sequence')
        if type(q) is not Call or q.token in self.tokens:
            raise ValueError('invalid or repeated request')
        self.pending = (at, q)
        self.last = at
        while self.history and at - self.history[0].at > 2 * GAP:
            item = self.history.popleft()
            if self.tokens.get(item.q.token) is item:
                del self.tokens[item.q.token]
                line = self.by_key[item.q.before]
                line.popleft()
                if not line:
                    del self.by_key[item.q.before]
        for group, cls, attr in ((receipts, Seen, 'seen'), (notes, Note, 'note')):
            for msg in group:
                if type(msg) is not cls:
                    raise ValueError('unexpected receipt')
                item = self.tokens.get(msg.token)
                if item is not None:
                    stamp = msg.stamp if cls is Seen else msg.received
                    if getattr(item, attr) is not None or stamp >= at:
                        item.conflict = True
                    setattr(item, attr, msg)
        line = self.by_key.get(q.before, ())
        if (len(line) != 2 or q.method != 'GET' or type(change) is not Change
                or change.service != q.service or not change.ended <= change.received < at):
            return NONE
        x, y = line
        if not (x.q.service == y.q.service == q.service
                and x.q.method == y.q.method == 'POST'
                and 0 < y.at - x.at <= GAP and 0 < at - y.at <= GAP
                and x.confirmed(at, True) and y.confirmed(at, False)
                and x.note.returned < change.ended <= y.at
                and x.result.joined is True and y.result.joined is False):
            return NONE
        if (x.q.kind not in (FORWARD, UNKNOWN) or y.q.kind not in (FORWARD, UNKNOWN)
                or y.result.status not in (409, None)
                or x.result.status is not None and not 200 <= x.result.status < 300):
            return NONE
        full = (x.q.kind == y.q.kind == FORWARD and x.result.status is not None
                and y.result.status == 409)
        if change.ended == y.at:
            return COINCIDENT if full else NONE
        return EXACT if full else INCOMPLETE

    def close(self, result):
        if (self.pending is None or type(result) is not Result
                or result.token != self.pending[1].token):
            raise ValueError('mismatched result')
        at, q = self.pending
        self.pending = None
        if q.before != result.after:
            self._discard(q.before)
            self._discard(result.after)
            return
        line = self.by_key.setdefault(q.before, deque())
        if len(line) == 2:
            del self.tokens[line.popleft().q.token]
        item = Entry(at, q, result)
        self.tokens[q.token] = item
        self.history.append(item)
        line.append(item)
