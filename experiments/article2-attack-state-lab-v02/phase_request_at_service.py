"""Passive phase inference at the executor. One trusted serial channel.

Only the intake fields are decoded before dispatch. Links belong to the
separate post-completion acknowledgement. Recreate both roles and start
a new observation period if the ordered channel breaks.
"""
from struct import Struct
from phase_request_multi import MultiReceiver
from phase_request_series import Intake, Query, Link

FIELD = Struct('!32s32sQQB')
END = Struct('!Q32s32s')
MAX = (1<<64)-1


def require(condition):
    if not condition:
        raise ValueError('bad intake transaction')


def code(value):
    require(type(value) is str and len(value)==32 and value.isascii()
            and value.isalnum() and all(c in '0123456789abcdef' for c in value))
    return value.encode('ascii')


def encode(calls):
    require(type(calls) is tuple and 1<=len(calls)<=4096)
    result = []
    for c in calls:
        require(type(c) is Intake and type(c.query) is Query)
        q = c.query
        require(type(c.service) is type(q.resource) is int and
                0<=c.service<=MAX and 0<=q.resource<=MAX and
                type(q.method) is str and q.method in ('GET','POST'))
        result.append(FIELD.pack(code(q.request),code(q.before),c.service,q.resource,
                                 int(q.method=='POST')))
    return b''.join(result)


def decode(payload):
    require(type(payload) is bytes and 0<len(payload)<=4096*FIELD.size
            and not len(payload)%FIELD.size)
    out = []
    for a,b,h,o,m in FIELD.iter_unpack(payload):
        require(m<2)
        req,key = a.decode('ascii'),b.decode('ascii')
        code(req)
        code(key)
        out.append(Intake(Query(req,key,o,('GET','POST')[m]),h))
    return tuple(out)


def acknowledge(gen,links):
    require(type(gen) is int and 1<=gen<=MAX and
            type(links) is tuple and 1<=len(links)<=4096)
    parts = []
    for link in links:
        require(type(link) is Link)
        parts.append(END.pack(gen,code(link.request),code(link.after)))
    return b''.join(parts)


class AtService:
    """One running group. Failure permanently invalidates this stream."""
    def __init__(self, models):
        self.receiver = MultiReceiver(*models)
        self.last = 0
        self.open = False
        self.valid = True

    def begin(self, gen, tick, calls):
        available,self.valid = self.valid,False
        require(available and not self.open and type(gen) is int and self.last<gen<=MAX)
        answer = self.receiver.begin(tick,calls,complete=True)
        require(self.receiver.valid)
        self.last,self.open,self.valid = gen,True,True
        return answer

    def finish(self, payload):
        available,self.valid = self.valid,False
        require(available and self.open and type(payload) is bytes and
                len(payload)==len(self.receiver.pending)*END.size)
        links = []
        for gen,a,b in END.iter_unpack(payload):
            require(gen==self.last)
            req,key = a.decode('ascii'),b.decode('ascii')
            code(req)
            code(key)
            links.append(Link(req,key))
        require(self.receiver.finish(tuple(links)))
        self.open,self.valid = False,True
