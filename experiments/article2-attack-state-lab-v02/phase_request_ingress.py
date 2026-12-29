"""Two serial lines, input from an instrumented local dispatcher, no enforcement.

The trusted dispatcher issues one call token at intake. It passes the result
ONLY to finish(), after the receiver has accounted for the estimate. The
service identifier must be the same local integer throughout the epoch.
A missing opening outcome invalidates continuation on that alias. Further
unknown keys in a damaged epoch must not inherit history.
"""
from time import perf_counter_ns
from struct import Struct
from typing import NamedTuple
from phase_request_arrival import Call, Result
from phase_request_handler_history import OPEN, UNKNOWN

ALL = 63
WIRE = Struct('<4sQQQBQ')


class Grant(NamedTuple):
    token: str
    before: str
    service: int
    after: str
    granted: bool


def _word(x):
    return type(x) is str and 0 < len(x) <= 128 and not x.isspace()


def reconcile(q, records):
    """Only the authorization channel may confirm rotation. No HTTP status or size."""
    if type(records) is not tuple or len(records) != 1 or type(records[0]) is not Grant:
        return None
    r = records[0]
    if (type(q) is not Call or q.method != 'POST' or q.kind not in (OPEN, UNKNOWN)
            or type(q.service) is not int or type(q.kind) is not int
            or not _word(r.token) or not _word(r.before) or not _word(r.after)
            or r.token != q.token or r.before != q.before
            or type(r.service) is not int or r.service < 0 or r.service != q.service
            or type(r.granted) is not bool or (r.before != r.after) != r.granted):
        return None
    return Result(q.token, r.after, None, False), r.granted, None


class Ingress:
    """One trusted producer and synchronous receiver per bounded epoch."""
    def __init__(self, model):
        self.model = model
        self.tickets = {}
        self.pending = None
        self.broken = False
        self.damaged = False
        self.live = set()
        self.blocked = set()
        self.seen = set()

    def _stop(self):
        self.broken = True
        self.tickets.clear()
        raise ValueError('invalid intake or completion')

    def begin(self, event):
        if self.broken or self.pending is not None or type(event) is not tuple or len(event)!=6:
            self._stop()
        q = event[1]
        if (type(q) is not Call or not _word(q.token) or not _word(q.before)
                or q.token in self.seen):
            self._stop()
        self.seen.add(q.token)
        self.pending = q
        if q.before in self.blocked or (self.damaged and q.before not in self.live):
            self.blocked.add(q.before)
            return False
        return True

    def issue(self,event):
        if not self.begin(event):
            return ALL
        at,q,receipts,notice,change,batch = event
        result = self.model.continuation(at,q,receipts,notes=batch,notice=notice,
                                         change=change,proof=self.tickets.get(q.before))
        if self.model.broken:
            self._stop()
        return result.joint

    def register(self,receiver,job,event):
        """Binding is checked again by the receiver of the immutable wire record."""
        if not self.begin(event):
            issued = perf_counter_ns()
            payload = WIRE.pack(b'PH01',job.serial,job.position,job.started,ALL,issued)
            received,start,end,used = receiver.receive(job,payload)
            return issued,received,start,end,used,ALL,False
        msg = receiver.observe(job,self.model,event,self.tickets.get(self.pending.before))
        if self.model.broken or msg[-1]:
            self._stop()
        return msg

    def finish(self,token,*,authorizations=None,ordinary=None):
        q = self.pending
        if (self.broken or q is None or token!=q.token or
                (authorizations is None)==(ordinary is None)):
            self._stop()
        self.pending = None
        if q.before in self.blocked:
            return False
        if ordinary is None:
            closure = reconcile(q,authorizations)
            if closure is None:
                # The failed line cannot be continued, even under a newly observed
                # key. Clear the model's pending slot without inventing success.
                self.damaged = True
                self.blocked.add(q.before)
                self.live.discard(q.before)
                self.tickets.pop(q.before,None)
                self.model.close(Result(token,q.before,None,False))
                if self.model.broken:
                    self._stop()
                return False
        else:
            if (type(ordinary) is not tuple or len(ordinary)!=3 or q.kind==OPEN
                    or type(ordinary[0]) is not Result or ordinary[0].token!=token
                    or ordinary[0].after!=q.before or ordinary[1] is not None):
                self._stop()
            closure = ordinary
        result,bit,size = closure
        if result.after in self.blocked:
            self._stop()
        proof = self.model.close(result,bit,size=size,access_source=bit is not None)
        if self.model.broken:
            self._stop()
        if result.after!=q.before:
            if proof is None:
                self._stop()
            self.tickets.pop(q.before,None)
            self.tickets[result.after] = proof
            self.live.discard(q.before)
        self.live.add(result.after)
        return True
