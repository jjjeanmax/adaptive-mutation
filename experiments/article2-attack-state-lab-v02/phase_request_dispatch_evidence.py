"""Passive two-source experiment. No phase annotation, client receipt or action.

Use one instance per session. A trusted adapter timestamps and authenticates
queue observations, including the complete batch for one immutable call. A
matching but untruthful source cannot be detected from its syntax. Both
branches inherit the two common-fault hypotheses of SourceAlternatives for
unreported causes. They do not enumerate arbitrary mixtures of hidden faults.
"""
from typing import NamedTuple

from phase_request_arrival import Call
from phase_request_handler_history import CATALOG, OPEN
from phase_request_scoped_exchange import ScopedExchange
from phase_request_source_alternatives import Interpretations, SourceAlternatives, disputed
from phase_request_two_lines import ALL, GAP


class QueueEvent(NamedTuple):
    call: Call
    event: str                 # queued / full / claimed
    opening: str               # opening token for a claim, otherwise ''
    issued: int
    received: int


def match(batch, call, after, before, opening=''):
    """Strictly earlier, exactly once, same clock domain, task, call and key."""
    if type(batch) is not tuple or len(batch) != 1:
        return None
    e = batch[0]
    if (type(e) is not QueueEvent or type(e.call) is not Call
            or any(type(a) is not type(b) for a,b in zip(e.call,call))
            or e.call != call or type(e.opening) is not str or e.opening != opening
            or type(e.event) is not str
            or not all(type(t) is int for t in (after,e.issued,e.received,before))
            or not 0 <= after < e.issued <= e.received < before <= after+GAP):
        return None
    return e.event


class _ClaimView(ScopedExchange):
    """The worker observation lasts for one reading, through grouping only."""
    claim = ()
    source = None
    used = False

    def _predict(self, q, at, change, proof):
        entry = self.tracker.live.get(q.before)
        if (entry and not entry[3] and self.claim and self.source
                and q.method == 'GET' and q.kind == CATALOG and change is None
                and not any(row[0] == entry[0] for _,_,row in self._closed)):
            opened, service, end = self.source
            if (opened == entry[1] and service == q.service and 0 < at-entry[2] <= GAP
                    and match(self.claim, q, end, at, opened) == 'claimed'):
                self._saved = q.before,entry
                self.tracker.live[q.before] = (*entry[:3],True)
                self.used = True
        return super()._predict(q, at, change, proof)

    def chain(self, *args, **kwargs):
        self._saved = None
        self.used = False
        try:
            return super().chain(*args, **kwargs)
        finally:
            if self._saved:
                key,entry = self._saved
                self.tracker.live[key] = entry
            self.claim = ()
            self.source = None


class DispatchEvidence(SourceAlternatives):
    """An earlier cause is resolved on closing only. No revision of issued masks."""
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._states = (_ClaimView(model,rules), _ClaimView(model,rules))
        self._accepted = {}
        self._at = self._end = -1
        self.cause = None

    def estimate(self, at, q, receipts=(), *, notes=(), notice=None, change=None, claims=()):
        if (type(q) is not Call or type(q.before) is not str or type(q.token) is not str
                or type(at) is not int):
            self.broken = True
            return Interpretations(ALL, ALL, ALL)
        if notice is not None:
            self._accepted.clear()
        if change is not None:
            self._accepted = {k:v for k,v in self._accepted.items()
                              if v[1] != getattr(change,'service',v[1])}
        source = self._accepted.get(q.before)
        if (source and self._end < at and type(receipts) is tuple and type(notes) is tuple
                and not any(getattr(r,'token',None) == source[0] for r in receipts+notes)):
            for state in self._states:
                state.claim = claims
                state.source = source
        self._at = at
        return super().estimate(at,q,receipts,notes=notes,notice=notice,change=change)

    def close(self, result, witness=None, *, size=None, access_source=False,
              admissions=(), closed=None):
        call,self._pending = self._pending,None
        if self.broken or call is None:
            self.broken = True
            return
        clock_ok = type(closed) is int and self._end < self._at < closed
        self._end = max(self._end,self._at,closed if type(closed) is int else -1)
        doubtful = disputed(call,result,witness,access_source)
        e = match(admissions,call,self._at,closed) if doubtful and clock_ok else None
        self.cause = e if e in ('queued','full') else None
        for k,(state,history) in enumerate(zip(self._states,self._proofs,strict=True)):
            if doubtful and (self.cause == 'queued' or (self.cause is None and k)):
                proof = state.close(result._replace(status=409),None,
                                    size=size,access_source=False)
            else:
                proof = state.close(result,witness,size=size,access_source=access_source)
            if state.broken:
                self.broken = True
                return
            if call.before != result.after:
                history.pop(call.before,None)
                history[result.after] = proof
        # A new claim requires a separately verified successful opening.
        # An intervening call invalidates this one-use opportunity.
        self._accepted.pop(call.before,None)
        if (clock_ok and call.method == 'POST' and call.kind == OPEN
                and access_source is True and witness is True and result.status == 200
                and call.before != result.after and result.joined is False):
            self._accepted[result.after] = call.token,call.service,closed
