"""Passive context for service switches under an existing server lineage.

Current service is an opaque nonnegative local pseudonym from intake. A new
object on the same service is not a switch. Missing, stale or inconsistent
service metadata must not certify a unique phase. One serialized owner.
"""
from time import perf_counter_ns
from phase_request_history import ALL, LIMIT
from phase_request_receive import Receipt
from phase_request_ready import PreparedObserver


def take(owner,version,tick,call,current,start,live,recipient,active,opened,still_live):
    receipt = Receipt(owner,version,tick,call,current,start,live=live)
    return receipt.take(recipient,active,opened,live=still_live)


def updated(last, service, method):
    if last is None:
        return service,4
    old,k = last
    if old!=service:
        return service,1 if method=='GET' else 4
    return service,min(k+1,4) if method=='GET' else 4


class Switches:
    """Track only the last committed service and a capped run of reads.

    The consumer reads once, within the active owner's invocation.
    A missing or ambiguous invocation invalidates its contextual history.
    """
    def __init__(self,owner,receive=take):
        if type(owner) is not PreparedObserver or owner.pending or owner.tick!=-1:
            raise ValueError('fresh prepared history required')
        self.receive = receive
        self.owner = owner
        self.version = owner.version
        self.history = {}
        self.pending = {}
        self.valid = True

    def read(self,version,tick,q,current,start,live,recipient,active,opened,still_live,
             service,actual_service):
        owner = self.owner
        if not (self.valid and version is not None and version is self.version
                and version is owner.version and len(owner.pending)==len(self.pending)
                and type(service) is type(actual_service) is int
                and service==actual_service and service>=0):
            self.valid = False
            return ALL
        mask = self.receive(owner,version,tick,q,current,start,live,
                            recipient,active,opened,still_live)
        if len(owner.pending)!=len(self.pending)+1:
            self.valid = False
            return ALL
        self.pending[q.request] = service
        if mask in (8,32) and q.method=='GET':
            prior = self.history.get(q.before)
            if prior is not None and (prior[0]!=service or prior[1]<4):
                mask |= 3
        if mask!=ALL and not start<=perf_counter_ns()<start+LIMIT:
            return ALL
        return mask

    def finish(self,tick,group,*,complete):
        o = self.owner
        ok = (self.valid and self.version is not None and o.version is self.version and
              len(self.pending)==len(o.pending) and
              o.finish(tick,group,complete=complete))
        if not ok:
            self.valid = False
            self.version = None
            return False
        for item,_ in group:
            q = item.query
            old = self.history.pop(q.before,None)
            self.history[item.after] = updated(old,self.pending[q.request],q.method)
        self.pending.clear()
        self.version = o.version
        return True
