"""Laboratory transition candidates on earlier server confirmations only."""
from collections import deque
from typing import NamedTuple
from phase_request_history import ALL, Query, key, query_ok


class ServiceCall(NamedTuple):
    query: Query
    after: str
    witness: str | None
    success: bool | None


def candidate(log,query,limit):
    if not query_ok(query) or query.method!='GET' or limit not in (2,12):
        return None
    n = len(log)
    i = n
    while i and log[i-1].query.method=='GET':
        i -= 1
        if n-i>=limit:
            return None
    block = log[max(i-4,0):i]
    if len(block)!=4 or any(e.query.method!='POST' for e in block):
        return None
    a,b,c,d = [e.query.resource for e in block]
    if a==b==c==d and all(e.witness=='auth' for e in block):
        if [e.success for e in block]==[False,False,False,True]:
            return 8
    if a==c and b==d and a!=b:
        other = (block[1],block[3],*log[i:])
        if all(e.witness=='flow' and e.success is True for e in other):
            return 32
    return None


class Transition:
    def __init__(self):
        self.log = {}
        self.last = -1
        self.closed = set()
        self.requests = set()
        self.valid = True

    def refine(self,tick,q,mask,limit):
        if not (self.valid and type(tick) is int and self.last<tick and query_ok(q)
                and q.before not in self.closed and q.request not in self.requests
                and type(mask) is int and 0<mask<=ALL):
            return ALL
        if mask.bit_count()==1:
            return mask
        proposal = candidate(tuple(self.log.get(q.before,())),q,limit)
        return proposal if proposal and proposal & mask else mask

    def commit(self,tick,group):
        if not (self.valid and type(tick) is int and self.last<tick
                and type(group) is tuple and 0<len(group)<=4096):
            self.valid = False
            return
        self.last = tick
        for e in group:
            if not (type(e) is ServiceCall and query_ok(e.query) and key(e.after)
                    and ((e.witness is None and e.success is None)
                         or (e.witness in ('auth','flow') and type(e.success) is bool))):
                self.valid = False
                return
            q,new = e.query,e.after
            if (q.before in self.closed or new in self.closed or q.request in self.requests
                    or (new!=q.before and new in self.log)):
                self.valid = False
                return
            self.requests.add(q.request)
            self.log.setdefault(q.before,deque(maxlen=16)).append(e)
            if new!=q.before:
                self.closed.add(q.before)
                self.log[new] = self.log.pop(q.before)
