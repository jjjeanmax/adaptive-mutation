"""Streaming estimator for bounded recordings with missing opening rows.

Feed trusted messages strictly before each issue; close that issue after
consuming its prediction. One service-change notification per recording.
Discard the object at a gap, integrity error or end of epoch. This is a
passive estimator; the bit set is never an authorization decision.
"""
from typing import NamedTuple

from phase_request_confirmed_predecessor import Continuity
from phase_request_kind_check import KindCheck
from phase_request_line_history import LineHistory
from phase_request_opening_order import OpeningOrder
from phase_request_opening_scope import Change
from phase_request_outcome_history import Note
from phase_request_prefix_evidence import PrefixEvidence, OPEN, FORWARD
from phase_request_scoped_exchange import ScopedExchange
from phase_request_worker_history import Call, Result, Seen


class Decision(NamedTuple):
    strict: int
    tied: int

    @property
    def possible(self):
        return self.strict | self.tied


class _Line:
    def __init__(self, setup, table):
        self.obs = ScopedExchange(*setup)
        self.kind = KindCheck(table)
        self.order = OpeningOrder()
        self.line = LineHistory(complete_start=False)
        self.prefix = PrefixEvidence()
        self.proof = None
        self.notified = self.changed = False
        self.sites = set()
        self.awaiting = []

    def issue(self, at, q, subtype, messages, mutation):
        notes = []
        waiting = []
        for token in self.awaiting:
            item = messages.get(token)
            if item is None or item.received >= at:
                waiting.append(token)
            else:
                notes.append(item)
        self.awaiting = waiting
        batch = tuple(sorted(notes,key=lambda m:m.received))
        seen = tuple(Seen(x.token,x.after,x.received) for x in batch)
        self.sites.add(q.service)
        notice = change = None
        reset = False
        if mutation is not None and mutation.received < at:
            if not self.notified:
                self.notified = reset = True
                notice = mutation.ended, mutation.received
            if mutation.service in self.sites:
                change = mutation
                if not self.changed:
                    self.changed = reset = True
        mask = self.obs.chain(at,q,seen,notes=batch,notice=notice,change=change,
                              proof=self.proof).grouped
        if self.obs.broken:
            raise ValueError('inconsistent observation')
        op = subtype if q.kind == FORWARD else None
        prior = self.kind.issue(mask,at,q,seen,changed=reset,subtype=op)
        value = self.order.issue(prior,at,q,seen,changed=reset,subtype=op).wide_second
        base = self.line.issue(value,at,q,seen,changed=reset,subtype=op)[-1]
        answer = self.prefix.issue(base,at,q,seen,changed=reset).widen
        self.check()
        self.awaiting.append(q.token)
        return answer

    def close(self, result, witness, size, verified, *, rotation=False):
        ticket = self.obs.close(result,witness,size=size,access_source=verified)
        if rotation:
            self.proof = ticket
        for model in (self.kind,self.order,self.line,self.prefix):
            model.close(result,witness,verified=verified)
        self.check()

    def check(self):
        if self.obs.broken or any(x.stopped for x in (self.kind,self.order,self.line,self.prefix)):
            raise ValueError('invalid session history')


class StreamingUnion:
    def __init__(self, setup, table):
        self.setup, self.table = setup, table
        self.branches = [(Continuity(allow_ties=x),{}) for x in (False,True)]
        self.mutation = None
        self.notes = {}
        self.observed = set()
        self.pending = None
        self.stopped = False

    def register(self, message):
        if self.stopped or self.pending is not None:
            raise ValueError('no message expected')
        self.stopped = True
        # Direct confirmations of visible operations are on the primary channel.
        # Receipt is the separate recovery feed, possibly delayed or misbound.
        if type(message) is Note:
            if message.token not in self.observed or message.token in self.notes:
                raise ValueError('unexpected direct confirmation')
            self.notes[message.token] = message
        elif type(message) is Change:
            if self.mutation is not None or not 0 <= message.ended <= message.received:
                raise ValueError('unexpected service change')
            self.mutation = message
        else:
            for model,_ in self.branches:
                model.register(message)
        self.stopped = False

    def issue(self, at, site, q, subtype=None):
        if self.stopped or self.pending is not None or type(q) is not Call:
            raise ValueError('no request expected')
        self.stopped = True
        answers = []
        for model, active in self.branches:
            pair = model.issue(at,site,q.before,q.token)
            if pair:
                auth, recovered = pair
                self.notes[auth.token] = Note(*recovered)
                line = active.pop(auth.before)
                opening = Call(auth.token,auth.before,'POST',q.service,OPEN)
                line.issue(auth.stamp,opening,None,self.notes,self.mutation)
                line.close(Result(auth.token,q.before,200,False),True,None,True,rotation=True)
                active[q.before] = line
            if q.before not in active:
                active[q.before] = _Line(self.setup,self.table)
            answers.append(active[q.before].issue(at,q,subtype,self.notes,self.mutation))
        self.pending = q
        self.stopped = False
        return Decision(*answers)

    def close(self, result, witness, size, verified):
        if self.stopped or self.pending is None:
            raise ValueError('no observation expected')
        self.stopped = True
        q = self.pending
        if result.token != q.token or result.after != q.before:
            raise ValueError('expected a visible non-rotating operation')
        for _,active in self.branches:
            active[q.before].close(result,witness,size,verified)
        self.observed.add(q.token)
        self.pending = None
        self.stopped = False
