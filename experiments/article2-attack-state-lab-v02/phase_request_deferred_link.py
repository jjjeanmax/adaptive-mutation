"""Streaming reconstruction for bounded epochs with one-use keys.

Use a strictly ordered common journal for the optional service ordinals. They
are not comparable to client receipt order. The direct and recovery channels
are separate, as in StreamingUnion. Start a new object after a gap or error.
"""
from typing import NamedTuple

from phase_request_opening_ledger import Authorization, OpeningLedger, Receipt, _word
from phase_request_streaming_union import Change, Note, Call, Result, OPEN, _Line

LIMIT = 16


class Point(NamedTuple):
    at: int
    position: int | None
    token: str
    site: str
    service: int


def earlier(left, right):
    """Only collector events in one stream may resolve a tie."""
    return left.at < right.at or (
        left.at == right.at and left.position is not None and
        right.position is not None and left.position < right.position)


def _position(value):
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError('invalid journal position')


class DeferredLink:
    """One interpretation; combine strict and tied via set union at the consumer.

    late='off' is the first-use check. 'clock' additionally admits delayed
    joins when authorization predates first use. 'journal' can order simultaneous
    authorization and first use with positions from the trusted collector.
    """
    def __init__(self, setup, table, *, order='strict', late='journal'):
        if order not in ('strict','tied','journal') or late not in ('off','clock','journal'):
            raise ValueError('unknown ordering')
        self.setup, self.table = setup, table
        self.order, self.late = order, late
        self.ledger = OpeningLedger()
        self.successors, self.positions = {}, {}
        self.initial, self.latest, self.trail, self.active = {}, {}, {}, {}
        self.retired = set()
        self.observed, self.notes = set(), {}
        self.pending = self.mutation = None
        self.stopped = False
        self.linked = self.delayed = 0

    def register(self, message, *, position=None):
        if self.stopped or self.pending is not None:
            raise ValueError('no message expected')
        self.stopped = True
        _position(position)
        if position is not None and type(message) is not Authorization:
            raise ValueError('only server authorizations take an ordinal')
        if type(message) is Change:
            if self.mutation is not None or not 0 <= message.ended <= message.received:
                raise ValueError('unexpected service change')
            self.mutation = message
        elif type(message) is Note:
            if message.token not in self.observed or message.token in self.notes:
                raise ValueError('unknown or duplicate direct confirmation')
            self.notes[message.token] = message
        else:
            self.ledger.register(message)
            if type(message) is Authorization:
                self.positions[message.token] = position
                if message.ok and message.before != message.after:
                    self.ledger._add(self.successors,message.before,message.token)
        self.stopped = False

    def _link(self, key, now):
        first = self.initial[key]
        token = self.ledger.claims.get(key)
        a = self.ledger.auth.get(token)
        r = self.ledger.receipts.get(token)
        if (a is None or r is None or not a.ok or not r.ok or a[:3] != r[:3]
                or a.site != first.site or a.after != key or a.before == key
                or not a.stamp <= r.stamp <= r.received < now
                or self.successors.get(a.before) != a.token
                or a.before in self.retired or a.token in self.observed):
            return False
        issued = Point(a.stamp,self.positions[token],a.token,a.site,first.service)
        if issued.at >= first.at and (self.late != 'journal' or not earlier(issued,first)):
            return False
        old = self.latest.get(a.before)
        if old is None or old.at > a.stamp:
            return False
        if old.at == a.stamp:
            if self.order == 'strict' or (self.order == 'journal' and not earlier(old,issued)):
                return False
        last = self.ledger.receipts.get(old.token)
        if (type(last) is not Receipt or last.before != a.before or last.after != a.before
                or not old.at <= last.stamp <= last.received < now):
            return False
        history = self.trail[key]
        if history and history[-1][0] >= now:
            return False
        # The earlier output is already final. Rebuild only the state for
        # the pending decision. _Line releases messages by their original time.
        line = self.active.pop(a.before)
        self.retired.add(a.before)
        self.trail.pop(a.before,None)
        self.notes[token] = Note(*r)
        opening = Call(a.token,a.before,'POST',first.service,OPEN)
        line.issue(a.stamp,opening,None,self.notes,self.mutation)
        line.close(Result(token,key,200,False),True,None,True,rotation=True)
        for t,call,op,outcome in history:
            line.issue(t,call,op,self.notes,self.mutation)
            line.close(*outcome)
        self.active[key] = line
        self.linked += 1
        self.delayed += bool(history)
        return True

    def issue(self, at, site, q, subtype=None, *, position=None):
        if self.stopped or self.pending is not None or type(q) is not Call:
            raise ValueError('no request expected')
        self.stopped = True
        _position(position)
        self.ledger._advance(at)
        key = q.before
        if (not _word(key) or not _word(q.token) or not _word(site) or key in self.retired
                or q.token in self.observed or q.token in self.notes):
            raise ValueError('invalid operation or reused identity')
        point = Point(at,position,q.token,site,q.service)
        if key not in self.initial:
            self.initial[key] = point
            self.trail[key] = []
        if key in self.trail and (self._link(key,at) or self.late == 'off'):
            del self.trail[key]
        if key not in self.active:
            self.active[key] = _Line(self.setup,self.table)
        answer = self.active[key].issue(at,q,subtype,self.notes,self.mutation)
        self.latest[key] = point
        self.pending = (at,q,subtype)
        self.stopped = False
        return answer

    def close(self, result, witness, size, verified):
        if self.stopped or self.pending is None:
            raise ValueError('no operation to close')
        self.stopped = True
        at,q,op = self.pending
        if result.token != q.token or result.after != q.before:
            raise ValueError('expected a visible non-rotating operation')
        outcome = (result,witness,size,verified)
        self.active[q.before].close(*outcome)
        history = self.trail.get(q.before)
        if history is not None:
            if len(history) < LIMIT:
                history.append((at,q,op,outcome))
            else:
                del self.trail[q.before]
        self.observed.add(q.token)
        self.pending = None
        self.stopped = False
