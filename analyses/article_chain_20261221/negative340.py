"""Passive projection of a prior binary result. No grant or status is inferred
for use by the service. Require unique trusted notes, serial callers and the
restricted closure alternatives of experiment 330. No positive projection.
"""
from adjacent340 import Four, fork_open, ALL
from repeat340 import Result, OPEN, UNKNOWN, Receipt
from phase_request_arrival import Seen
from phase_request_ingress import Grant
from phase_request_outcome_history import Note


class Negative(Four):
    def __init__(self,factory):
        super().__init__(factory)
        self.negative = {}
        self.consulted = self.improved = 0

    def _audit(self, e, snapshots):
        active = {old[1].token:old for old,_,a,b in self.wait if self._lost(a,b)}
        if type(e) is not tuple or len(e)!=6 or type(e[0]) is not int:
            return self.stop('event')
        if type(e[2]) is not tuple or type(e[5]) is not tuple or len(e[2])!=len(e[5]):
            return self.stop('notes')
        for ack,n in zip(e[2],e[5]):
            if type(n) is not Note or type(ack) is not Seen or type(n.token) is not str:
                return self.stop('type')
            if n.token not in active:
                continue
            at,q = active[n.token][:2]
            if (n.token in self.negative or type(n.ok) is not bool or
                    type(n.returned) is not int or type(n.received) is not int or
                    not at<=n.returned<=n.received<e[0] or n.before!=q.before or
                    ack!=(n.token,n.after,n.received)):
                return self.stop('invalid note')
            if not n.ok and n.before==n.after:
                self.negative[n.token] = n
        if type(snapshots) is not dict:
            return self.stop('snapshot')
        for token,n in self.negative.items():
            pair=snapshots.get(token,((),()))
            if type(pair) is not tuple or len(pair)!=2 or not all(type(a) is tuple for a in pair):
                return self.stop('snapshot')
            rows, rot = pair
            if rot or any(type(r) is not Receipt or r.status!=401 or r.after!=n.after or
                          r.before!=n.before or r.received<n.returned for r in rows):
                return self.stop('contradiction')

    def issue(self,e,*,subtype=None,snapshots=None):
        if self.wait and not self.reason:
            self._audit(e,{} if snapshots is None else snapshots)
        mask=super().issue(e,subtype=subtype,snapshots=snapshots)
        if self.negative:
            still=set(self.missing())
            self.negative={k:v for k,v in self.negative.items() if k in still}
        return mask

    def _project(self,event,subtype):
        original=super()._project(event,subtype)
        if original!=ALL or not self.negative:
            return original
        self.consulted+=1
        # The input may be ambiguous. Fork only independent local replicas.
        try:
            histories=[fork_open(t) for t in self.tracks]
            for j,(e,kind,auth,ordinary) in enumerate(self.wait):
                q=e[1]
                extra=q.token in self.negative and self._lost(auth,ordinary)
                if extra and q.kind not in (OPEN,UNKNOWN):
                    return ALL
                nxt=[]
                for t in histories:
                    if j:
                        t.issue(e,subtype=kind)
                    if t.stop_all:
                        return ALL
                    if extra:
                        if t.pending is None:
                            return ALL
                        if q.kind==UNKNOWN:
                            for status in (None,401):
                                child=fork_open(t)
                                payload=Result(q.token,q.before,status,False),None,None
                                if not child.finish(q.token,ordinary=payload):
                                    return ALL
                                nxt.append(child)
                        no=Grant(q.token,q.before,q.service,q.before,False)
                        if not t.finish(q.token,authorizations=(no,)):
                            return ALL
                    else:
                        t.finish(q.token,authorizations=auth,ordinary=ordinary)
                    if t.stop_all:
                        return ALL
                    nxt.append(t)
                if len(nxt)>81:
                    return ALL
                histories=nxt
            mask=0
            for t in histories:
                x=t.issue(event,subtype=subtype)
                if (t.stop_all or t.unbound is not None or not t.pending
                        or t.pending[0] in t.failed or type(x) is not int or not 1<=x<=ALL):
                    return ALL
                mask|=x
        except (TypeError, ValueError, AttributeError, KeyError, OverflowError):
            return ALL
        self.improved+=int(mask!=ALL)
        return mask
