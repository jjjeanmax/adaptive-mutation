"""Passive state continuity for one registered, immutable serial task.

Keep only previously confirmed links. Narrowing or revising a prediction is
experimental. It never authorizes a request or authenticates an assignment.
"""
from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import (DESCRIBE, CATALOG, OPEN, FORWARD,
                                            READ_REMOTE, UNMAPPED)
from phase_request_ingress import ALL, reconcile
from phase_request_outcome_history import Note


class Chain:
    """One instance per task generation. Input order is the physical order."""
    def __init__(self, base, *, evidence=True, continuation=True):
        self.base = base
        self.evidence = evidence
        self.continuation = continuation
        self.disabled = False
        self.block = {}
        self.previous = self.pending = None
        self.time = -1

    def stop(self):
        self.disabled = True
        self.pending = self.previous = None
        self.block.clear()
        return ALL

    def link(self, event):
        at, q, seen, notice, change, notes = event
        if (self.previous is None or notice is not None or change is not None
                or type(seen) is not tuple or type(notes) is not tuple
                or len(seen)!=1 or len(notes)!=1):
            return False
        tick, prev, sub, answer, raw, after, ok, denied = self.previous
        x, y = seen[0], notes[0]
        return (type(x) is Seen and type(y) is Note and type(y.ok) is bool
                and x.token==y.token==prev.token and x.token!=q.token
                and y.before==prev.before and x.after==y.after==after==q.before
                and all(type(t) is int for t in (x.stamp,y.received,y.returned))
                and tick<=y.returned<=y.received==x.stamp<at and ok==y.ok)

    def revise(self, event, raw):
        q = event[1]
        if not self.link(event):
            self.block.clear()
            return raw
        _, prev, sub, answer, past, _, ok, denied = self.previous
        if prev.method=='GET' and prev.kind in (CATALOG,DESCRIBE,UNMAPPED):
            count, observed = self.block.get(prev.service,(0,False))
            self.block[prev.service] = min(2,count+int(denied)), observed or past==2
        else:
            self.block.clear()
        if raw==ALL:
            return raw
        if (self.evidence and q.method=='POST' and q.kind==OPEN
                and self.block.get(q.service)==(2,True)):
            return 4
        if not self.continuation or prev.service!=q.service:
            return raw
        if prev.kind==OPEN and answer==4:
            if not ok and q.kind==OPEN and q.method=='POST' and raw&4:
                return 4
            if ok and q.kind==CATALOG and q.method=='GET' and raw&8:
                return 8
        if not ok:
            return raw
        if (prev.kind==FORWARD and sub=='J' and answer==16 and q.kind==READ_REMOTE
                and q.method=='GET' and raw&32):
            return 32
        if (q.kind==prev.kind and q.method==prev.method and raw&answer
                and (q.kind,answer) in ((CATALOG,8),(FORWARD,16),(READ_REMOTE,32))):
            return answer
        return raw

    def issue(self,event,*,subtype=None):
        if self.disabled or self.pending is not None:
            return self.stop()
        try:
            at,q,seen,notice,change,batch = event
            if (type(event) is not tuple or type(at) is not int or at<self.time
                    or type(q) is not Call or type(q.service) is not int or q.service<0
                    or type(q.kind) is not int):
                return self.stop()
            raw = self.base.issue(event,subtype=subtype)
            if self.base.disabled or type(raw) is not int or not 1<=raw<=ALL:
                return self.stop()
            distinct = at>self.time
            if not distinct:
                self.block.clear()
                self.previous = None
            answer = self.revise(event,raw)
            self.time = at
            self.pending = (at,q,subtype,answer,raw,distinct)
            return answer
        except (ValueError,TypeError,AttributeError,OverflowError):
            return self.stop()

    def finish(self,token,*,authorizations=None,ordinary=None):
        try:
            if self.disabled or self.pending is None or self.pending[1].token!=token:
                raise ValueError('no matching prediction')
            at,q,sub,answer,raw,distinct = self.pending
            self.pending = self.previous = None
            if q.kind==OPEN:
                proof = reconcile(q,authorizations)
                if ordinary is not None or proof is None:
                    raise ValueError('unbound opening')
                after,ok,denied = proof[0].after,proof[1],False
            else:
                if (authorizations is not None or type(ordinary) is not tuple
                        or len(ordinary)!=3 or type(ordinary[0]) is not Result
                        or ordinary[0].token!=token or ordinary[0].after!=q.before):
                    raise ValueError('unbound result')
                status = ordinary[0].status
                if type(status) is not int:
                    distinct = False
                    status = 0
                after,ok,denied = q.before,200<=status<300,status==401
            if (not self.base.finish(token,authorizations=authorizations,ordinary=ordinary)
                    or self.base.disabled):
                raise ValueError('lost base')
            if distinct:
                self.previous = at,q,sub,answer,raw,after,ok,denied
            else:
                self.block.clear()
            return True
        except (ValueError,TypeError,AttributeError,OverflowError):
            self.stop()
            return False
