"""Stateful passive observer. No endpoint calls, actions or automatic authorization.

One instance per ordered, trusted service namespace. A caller supplies the
actual current invocation, not an identifier reconstructed from a label.
Never pass a future result to decide(). Feed an entire timestamp group
through finish() after the final decision of that group.
"""
from typing import NamedTuple
from phase_request_history import ALL, Query, Completion, key, query_ok
from phase_request_partial import PartialHistory
from phase_request_transition import Transition, ServiceCall


class Witness(NamedTuple):
    query: Query
    after: str
    received: int
    source: str
    success: bool


class Answer(NamedTuple):
    phases: int = ALL
    lab: int = ALL
    prior: int = ALL
    reason: str = 'invalid'


def combine(item, other, tick):
    """Match only already observed, uniquely bound service records.

    Missing, future or wrongly bound records give no extra information.
    Contradictory results retire the status for this particular request.
    """
    q,new = item.query,item.after
    empty = ServiceCall(q,new,None,None)
    if not (type(other) is Witness and query_ok(other.query) and other.query==q
            and key(other.after) and new==other.after and type(other.received) is int
            and 0<=other.received<=tick and type(other.success) is bool
            and type(other.source) is str and other.source in ('auth','flow')
            and (other.source!='auth' or q.method=='POST')):
        return item,empty
    if item.observed and (200<=item.status<300)!=other.success:
        return Completion(q,new,200,False),empty
    return (Completion(q,new,200 if other.success else 500,True),
            ServiceCall(q,new,other.source,other.success))


class Observer:
    """Always returns a mask. 'lab' is a diagnostic only.

    For a candidate inferred solely from the transition, phases includes
    the alternative routine explanation even if the previous model missed it.
    Without recent outcomes the public mask remains fully uncertain.
    """
    def __init__(self,model,extra,*,limit=12):
        if type(limit) is not int or limit not in (2,12):
            raise ValueError('unsupported history window')
        self.limit = limit
        self.partial = PartialHistory(model,extra)
        self.transition = Transition()
        self.pending = {}
        self.tick = -1
        self.valid = True

    def decide(self,tick,observed,current,*,live):
        if not (self.valid and type(tick) is int and live is True
                and query_ok(observed) and query_ok(current) and observed==current
                and observed.request not in self.pending
                and (not self.pending or tick==self.tick)):
            return Answer()
        out = self.partial.infer(tick,observed)
        if out.reason=='invalid':
            return Answer()
        self.tick = tick
        self.pending[observed.request] = observed
        candidate = self.transition.refine(tick,observed,out.possible,self.limit)
        safe,reason = out.guarded,out.reason
        if candidate!=out.possible:
            if out.reason=='observed':
                safe,reason = out.possible|1,'purpose_unverified'
        return Answer(safe,candidate,out.possible,reason)

    def finish(self,tick,group,*,complete):
        """One (Completion, optional Witness) per query in observed order."""
        if not (self.valid and complete is True and type(tick) is int and tick==self.tick
                and type(group) is tuple and 0<len(group)==len(self.pending)):
            self.valid = False
            return False
        completed,service = [],[]
        for entry,q in zip(group,self.pending.values(),strict=True):
            if not (type(entry) is tuple and len(entry)==2 and type(entry[0]) is Completion
                    and query_ok(entry[0].query) and q==entry[0].query and key(entry[0].after)
                    and type(entry[0].status) is int and 100<=entry[0].status<=599
                    and type(entry[0].observed) is bool):
                self.valid = False
                return False
            item,confirmation = combine(*entry,tick)
            completed.append(item)
            service.append(confirmation)
        self.partial.commit(tick,tuple(completed),complete=True)
        self.transition.commit(tick,tuple(service))
        self.pending.clear()
        self.valid = self.partial.binding.valid and self.transition.valid
        return self.valid
