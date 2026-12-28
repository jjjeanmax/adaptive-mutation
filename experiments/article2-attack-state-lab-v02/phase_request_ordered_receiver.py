"""Passive local ordering for one serialized receiver, without a controller.

Registration, delivery and completion are ordered by the same receiver.
A change of alias only links the operation history, never the purpose.
"""
from typing import NamedTuple

from phase_request_handler_lineage import Request, Finish
from phase_request_history import key
from phase_request_return_rank import History, advance, COUNT, METHOD
from phase_request_two_lines import GAP, ALL, status_ok


class Ticket(NamedTuple):
    query: Request
    results: tuple
    linked: bool
    at: int
    order: int


class Receiver:
    """One trusted serialized caller per study period. Invalid order stops reuse."""
    def __init__(self, observer):
        self.observer = observer
        self.tick = -1
        self.active = {}
        self.snapshot = {}
        self.retired = set()
        self.seen = set()
        self.receipts = {}
        self.pending = self.received = None
        self.order = 0
        self.broken = False

    def stop(self):
        self.broken = True
        self.pending = self.received = None

    def begin(self, tick, q, *, proof=None):
        self.order += 1
        if (self.broken or self.pending is not None or type(tick) is not int
                or tick < 0 or tick < self.tick or type(q) is not Request
                or not key(q.request) or q.request in self.seen or not key(q.before)
                or q.before in self.retired or type(q.service) is not int or q.service < 0
                or type(q.kind) is not int or not 0 <= q.kind < COUNT
                or type(q.method) is not str or q.method not in METHOD):
            self.stop()
            return Ticket(q,(ALL,)*12,False,tick,self.order)
        if tick > self.tick:
            self.snapshot = self.active.copy()
            self.receipts = {}
            self.tick = tick
        self.seen.add(q.request)

        def evaluate(history):
            if history and q.before not in history:
                return (ALL,)*4
            entry = history.get(q.before,History())
            past = entry.history if 0 <= entry.last and tick-entry.last<=GAP else ()
            return self.observer.issue({(past,)},q.method,q.service,q.kind)[:4]

        old = evaluate(self.snapshot)
        linked = (q.before not in self.snapshot and proof is not None
                  and self.receipts.get(q.before) is proof)
        # Within this tick, add only the prefix through creation of this alias.
        early = evaluate({q.before:proof[0]}) if linked else old
        latest = evaluate(self.active)
        self.pending = Ticket(q,old+early+latest,linked,tick,self.order)
        return self.pending

    def accept(self, ticket):
        self.order += 1
        if self.broken or ticket is None or self.pending is not ticket or self.received is not None:
            self.stop()
            return False
        self.received = self.order
        return True

    def close(self,ticket,outcome):
        self.order += 1
        if (self.broken or not self.received or self.pending is not ticket
                or type(outcome) is not Finish or not key(outcome.request)
                or ticket.query.request!=outcome.request or not key(outcome.after)
                or outcome.after in self.retired
                or outcome.status is not None and not status_ok(outcome.status)):
            self.stop()
            return None
        q = ticket.query
        previous = self.active.pop(q.before,History())
        if outcome.after in self.active or len(self.active)>=2:
            self.stop()
            return None
        if q.before!=outcome.after:
            self.retired.add(q.before)
            self.receipts.pop(q.before,None)
        mark = 0 if outcome.status is None else 1 if 200<=outcome.status<300 else 2
        value = advance(previous,self.tick,(METHOD[q.method],mark,q.service*COUNT+q.kind),0)
        self.active[outcome.after] = value
        self.pending = self.received = None
        if q.before!=outcome.after:
            self.receipts[outcome.after] = (value,self.order)
            return self.receipts[outcome.after]
        return None
