"""Passive two-task controls. No action, label or future reply is an input.

Use one instance for a pair of serialized tasks. The parent intake verifies
the issuer, key rotation, group order, receipts and the pre-decision cut.
Deliver only authenticated receipts. Absence of retries is observational.
"""
from typing import NamedTuple
from phase_request_read_continuity import ReadContinuity, DISPUTED, SURVEY
from phase_request_shared_read import Bound, Call, EXACT
from phase_request_handler_history import CATALOG, OPEN
from phase_request_two_lines import ALL, GAP


class Known(NamedTuple):
    key: str
    service: int
    stamp: int
    retry: bool


class Answer(NamedTuple):
    original: int
    order: int
    chain_only: int
    both: int
    bounded: int
    symmetric: int
    parallel: int
    asymmetric: int
    evidence: int


def propose(prior, flags, parallel, same, asymmetric):
    original=prior.baseline
    ordered=bool(flags & EXACT)
    continued=bool(prior.support)
    refine=original==DISPUTED and ordered and continued
    return Answer(original,
                  SURVEY if ordered and original==DISPUTED else original,
                  prior.sliding,
                  SURVEY if refine else original,
                  SURVEY if refine and prior.support&2 else original,
                  original|int(same),original|int(parallel),
                  SURVEY if refine and asymmetric else original,
                  int(ordered)+2*int(continued)+4*int(parallel)+8*int(same)+16*int(asymmetric))


class Pair:
    """A return belongs to exactly one earlier token and task key."""
    def __init__(self):
        self.open=[None,None]
        self.denied=[None,None]
        self.shared=Bound()
        self.pending={}
        self.last=[-1,-1]

    def closed(self,lane,at,q,item,r,access):
        if q.token in self.pending or q.token!=r.token or lane not in (0,1):
            raise ValueError('bad closing record')
        self.pending[q.token]=(lane,at,q,item,r,access)

    def returned(self,receipt,cut):
        lane,issued,q,item,r,access=self.pending.pop(receipt.token)
        t=receipt.stamp
        if not issued<=t<cut or r.after!=receipt.after:
            raise ValueError('receipt not available')
        obj=Call(q.method,q.service,q.kind,item if q.kind==CATALOG else None)
        self.shared.returned(lane,t,obj,r.status,q.before!=r.after)
        old,self.open[lane]=self.open[lane],None
        denied,self.denied[lane]=self.denied[lane],None
        previous,self.last[lane]=self.last[lane],max(issued,self.last[lane])
        if r.joined or previous>=issued:
            return
        if q.method=='POST' and q.kind==OPEN:
            if r.status==401 and access is False and q.before==r.after:
                self.denied[lane]=(q.service,q.before,t)
            if r.status==200 and access is True and q.before!=r.after:
                retry=(denied is not None and denied[:2]==(q.service,q.before)
                       and 0<issued-denied[2]<=GAP)
                self.open[lane]=Known(r.after,q.service,t,retry)
        elif (old and q.method=='GET' and q.kind==CATALOG and q.service==old.service
              and q.before==r.after==old.key and r.status==200 and 0<issued-old.stamp<=GAP):
            self.open[lane]=old._replace(stamp=t)

    def evidence(self,at,q,lane,item):
        if lane is None or q.method!='GET' or q.kind!=CATALOG:
            return (0,False,False,False)
        flags=self.shared.observe(lane,at,Call(q.method,q.service,q.kind,item))
        a,b=self.open[lane],self.open[1-lane]
        if (self.pending or not a or not b or not 0<at-a.stamp<=GAP or not 0<at-b.stamp<=GAP
                or a.key==b.key or a.key!=q.before or a.service!=b.service or a.service!=q.service):
            return flags,False,False,False
        return flags,True,a.retry==b.retry,a.retry and not b.retry


class PairedHistory(ReadContinuity):
    def __init__(self,model,rules):
        super().__init__(model,rules)
        self.evidence=Pair()
        self.item=None
        self._changed=-1

    def intake(self,at,q,receipts=(),*,item=None,change=None,**kwargs):
        self.item=item
        prior=super().chain(at,q,receipts,change=change,**kwargs)
        if self.broken:
            return Answer(*([ALL]*8),0)
        try:
            for receipt in receipts:
                self.evidence.returned(receipt,at)
            if change and change.ended>self._changed:
                self._changed=change.ended
                self.evidence.open=[None,None]
                self.evidence.denied=[None,None]
            entry=self.tracker.live.get(q.before)
            lane=entry[0] if entry and entry[3] else None
            return propose(prior,*self.evidence.evidence(at,q,lane,item))
        except (KeyError,ValueError):
            self._stop()
            return Answer(*([ALL]*8),0)

    def close(self,result,witness=None,*,size=None,access_source=False):
        q=self.pending
        proof=super().close(result,witness,size=size,access_source=access_source)
        if not self.broken:
            self.evidence.closed(self._lanes[result.after],self.tracker.tick,q,
                                 self.item,result,witness if access_source else None)
        return proof
