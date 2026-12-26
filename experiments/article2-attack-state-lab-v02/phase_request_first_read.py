"""Passive diagnostic for the first two service calls in an authenticated task.

Compares hypotheses. No output authorizes action. The service operator attests
the type of a completed result, separately from any order of the task owner.
"""
from collections import Counter
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_restored import identity
from phase_request_service_history import History


class Order(NamedTuple):
    scope: tuple         # session, task, revision
    line: str
    first: str
    second: str
    services: tuple
    consumer: str
    received: int
    expires: int


class Match(NamedTuple):
    scope: tuple
    line: str
    first: str
    second: str
    services: tuple
    consumer: str

    def covered(self, order, at, *, trusted=False):
        if (trusted is not True or type(order) is not Order or type(at) is not int
                or type(order.received) is not int or type(order.expires) is not int
                or not 0 <= order.received < at < order.expires):
            return False
        return (type(order.scope) is tuple and len(order.scope)==3
                and key(order.scope[0]) and key(order.scope[1])
                and type(order.scope[2]) is int and order.scope[2]>0
                and type(order.services) is tuple and len(order.services)==2
                and all(type(v) is int and v>=0 for v in order.services)
                and order.services[0]!=order.services[1]
                and all(key(k) for k in order[1:4]) and order.first!=order.second
                and key(order.consumer) and self==order[:6])


class Previous(NamedTuple):
    match: Match | None = None
    description: bool | None = None

    def alternatives(self, mask, at, order=None, *, trusted=False):
        """Base, service switch, previous service description, exact commission."""
        if type(mask) is not int or not 1<=mask<=ALL:
            return (ALL,)*4
        if mask!=3 or self.match is None:
            return (mask,)*4
        typed = self.description is True
        covered = typed and self.match.covered(order,at,trusted=trusted)
        return mask,2,2 if typed else mask,1 if covered else mask


class FirstRead:
    """One serialized stream. The caller supplies verified receipts at close.

    close may be deferred until before the next use. Only the immediately
    previous complete, unrotated singleton at the start of this line qualifies.
    Reading another same-tick request may never change the current answer.
    """
    def __init__(self,scope,consumer):
        if (type(scope) is not tuple or len(scope)!=3 or not key(scope[0])
                or not key(scope[1]) or type(scope[2]) is not int or scope[2]<1
                or not key(consumer)):
            raise ValueError('bad scope')
        self.scope = scope
        self.consumer = consumer
        self.order = History()
        self.pending = {}
        self.last = {}

    def begin(self, tick, fields, *, complete):
        inputs = self.order.begin(tick,fields,complete=complete)
        if not self.order.valid:
            return (Previous(),)*len(inputs)
        result = []
        for field,info in zip(fields,inputs,strict=True):
            rid,k = identity(field)
            old,first = self.last.get(k,(-LIMIT-1,None))
            initial = tick-old>LIMIT
            proof = Previous()
            if info.method=='GET' and not initial and first is not None:
                req,service,kind = first
                if service!=field.service:
                    proof = Previous(Match(self.scope,k,req,rid,
                                          (service,field.service),self.consumer),kind)
            result.append(proof)
            self.pending[rid] = k,field.service,initial and info.method=='GET'
        return tuple(result)

    def close(self,links,codes,kinds,*,verified):
        pending,self.pending = self.pending,{}
        if not self.order.close(links,codes,verified=verified):
            self.last.clear()
            return False
        sizes = Counter(k for k,_,_ in pending.values())
        moved = {name for rid,name in links if name!=pending[rid][0]}
        for rid,name in links:
            k,service,eligible = pending[rid]
            code = codes.get(rid)
            first = None
            if (k==name and k not in moved and sizes[k]==1 and eligible
                    and type(code) is int and 200<=code<300):
                value = kinds.get(rid) if type(kinds) is dict else None
                first = rid,service,value if type(value) is bool else None
            self.last[name] = self.order.last,first
        for rid,name in links:
            k = pending[rid][0]
            if k!=name:
                self.last.pop(k,None)
        return True
