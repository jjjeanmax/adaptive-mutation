"""Optional, passive scheduler boundary for two ongoing observation lines.

One trusted scheduler and clock domain per instance. The adapter verifies
issuer and assignment to the two initial keys. A start is a statement of
scope only. The result cannot establish purpose or grant authorization.
"""
from typing import NamedTuple

from phase_request_history import key
from phase_request_opening_cycle import OpeningCycle, StartedPair, GAP
from phase_request_handler_history import OPEN


class Start(NamedTuple):
    scope: str
    slot: int
    revision: int
    before: str
    service: int
    token: str
    issued: int
    received: int


class Comparison(NamedTuple):
    original: int
    known: int
    first_cycle: int
    registered: int
    evidence: int


class Revision(OpeningCycle):
    """Auxiliary history only, kept separate from the underlying model."""

    def __init__(self, scope, keys):
        super().__init__()
        if (not key(scope) or type(keys) is not tuple or len(keys)!=2
                or not all(map(key,keys)) or keys[0]==keys[1]):
            raise ValueError('two independent initial bindings required')
        self.scope=scope
        self.keys=list(keys)
        self.high=[0,0]
        self.active=[None,None]
        self.slot=[None,None]
        self.last_return=[-1,-1]

    def change(self, ended):
        if ended>self.cut:
            self.active=[None,None]
        super().change(ended)

    def enroll(self,lane,at,q,note):
        # Called after past receipts but strictly before this request closes.
        if note is None:
            if q.method=='POST' and self.negative[lane] is None:
                self.active[lane]=None
            return
        self.active[lane]=None
        if (type(note) is not Start or q.method!='POST' or q.kind!=OPEN
                or not key(note.scope) or note.scope!=self.scope
                or type(note.slot) is not int or note.slot not in (0,1)
                or type(note.revision) is not int or note.revision<=self.high[lane]
                or not key(note.before) or note.before!=q.before
                or note.before!=self.keys[note.slot]
                or not key(note.token) or note.token!=q.token
                or type(note.service) is not int or note.service!=q.service
                or type(note.issued) is not int or type(note.received) is not int
                or not max(self.cut,self.last_return[lane])<note.issued<=note.received<at
                or at-note.issued>GAP or self.slot[lane] not in (None,note.slot)
                or self.slot[1-lane]==note.slot
                or any(row[0]==lane for row in self.pending.values())):
            return
        self.slot[lane]=note.slot
        self.high[lane]=note.revision
        self.active[lane]=note.revision
        self.started[lane]=False
        self.negative[lane]=self.state[lane]=None
        self.open[lane]=self.denied[lane]=None
        self.initial[lane]=False
        self.leading[lane]=True

    def returned(self, receipt, cut):
        lane,issued,q,_,result,_=self.pending[receipt.token]
        super().returned(receipt,cut)
        self.last_return[lane]=max(self.last_return[lane],receipt.stamp)
        if q.before in self.keys:
            slot=self.keys.index(q.before)
            self.keys[slot]=result.after
        else:
            self.active[lane]=None
        if (issued<=self.cut or result.joined or
                (self.negative[lane] is None and not self.initial[lane])):
            self.active[lane]=None

    def comparable(self,at,q,lane):
        a,b=self.active
        if a is None or a!=b or not all(self.initial):
            return False
        return self.evidence(at,q,lane,None)[1]


class ScheduledPair(StartedPair):
    """Emit the old comparisons and the revision-aware mask on every call."""

    def __init__(self,model,rules,*,scope,keys,start_verified=False):
        super().__init__(model,rules,start_verified=start_verified)
        self.revision=Revision(scope,keys)

    def intake(self,at,q,receipts=(),*,start=None,change=None,**kwargs):
        v=super().intake(at,q,receipts,change=change,**kwargs)
        enabled=False
        if not self.broken:
            aux=self.revision
            if change is not None:
                aux.change(change.ended)
            for receipt in receipts:
                aux.returned(receipt,at)
            lane=self._lanes.get(q.before,len(self._lanes))
            aux.enroll(lane,at,q,start)
            entry=self.tracker.live.get(q.before)
            if entry and entry[3]:
                enabled=aux.comparable(at,q,lane)
        return Comparison(v.original,v.known,v.first_cycle,
                          v.original|int(enabled),int(enabled))

    def close(self,result,witness=None,*,size=None,access_source=False):
        q=self.pending
        proof=super().close(result,witness,size=size,access_source=access_source)
        if not self.broken:
            self.revision.closed(self._lanes[result.after],self.tracker.tick,q,
                                 self.item,result,witness if access_source else None)
        return proof
