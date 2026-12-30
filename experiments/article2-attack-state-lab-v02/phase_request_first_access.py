"""Passive uncertainty at the first access request after missing receipts.

This is a reporting layer for one *already bound* serial task. A server
status describes the earlier call, not delivery to the client or intent.
After a recovered start, a local denial is compatible with ordinary use
as well as attempted access. No decision feeds back into the estimator.
"""
from phase_request_arrival import Call, Result, key
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN, UNMAPPED
from phase_request_two_lines import ALL


class FirstAccess:
    def __init__(self):
        self.open = True
        self.last = -1
        self.initial = self.pending = None
        self.denied = set()

    def stop(self):
        self.open = False
        self.pending = None
        self.denied.clear()

    def issue(self,event,mask,*,restored):
        if not self.open:
            return mask
        at,q,_,notice,change,_ = event
        if (type(at) is not int or at<=self.last or type(q) is not Call
                or type(mask) is not int or not 1<=mask<=ALL
                or notice is not None or change is not None or self.pending is not None
                or not key(q.before) or not key(q.token) or type(q.kind) is not int
                or type(q.service) is not int or q.service<0
                or self.initial not in (None,q.before)):
            self.stop()
            return mask
        self.last,self.initial = at,q.before
        if q.method=='GET' and q.kind in (CATALOG,DESCRIBE,UNMAPPED):
            self.pending = q
            return mask
        widen = (q.method=='POST' and q.kind==OPEN and q.service in self.denied
                 and restored is True)
        self.stop()
        return mask|5 if widen else mask

    def close(self,ordinary):
        if not self.open:
            return
        prev,self.pending = self.pending,None
        if (prev is None or type(ordinary) is not tuple or len(ordinary)!=3
                or type(ordinary[0]) is not Result or ordinary[1] is not None):
            self.stop()
            return
        r = ordinary[0]
        if (r.token!=prev.token or r.after!=prev.before or r.joined is not False
                or type(r.status) is not int or not 100<=r.status<600):
            self.stop()
        elif r.status==401:
            self.denied.add(prev.service)
