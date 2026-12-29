"""Passive serial observation inside ONE trusted task attempt.

A receipt permits retaining history as a feature. It cannot extend a task's
validity, establish an incident, identify the purpose or grant access.
"""
from phase_request_arrival import Call, Result, Seen
from phase_request_cadence import Cadence, Paced
from phase_request_handler_history import CATALOG, READ_REMOTE, UNMAPPED
from phase_request_ingress import ALL
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP


class Continuity(Cadence):
    """Compress only an evidenced repetition. Leave every other gap intact."""
    def __init__(self):
        super().__init__(fixed=True)
        self.repeated = False

    def advance(self,tick):
        if type(tick) is not int or tick<0 or (self.ticks and tick<self.ticks[-1]):
            raise ValueError('clock order')
        if self.ticks and tick==self.ticks[-1]:
            return self.features[-1]
        if len(self.ticks)>=4096:
            raise ValueError('new attempt required')
        value = tick
        if self.ticks:
            dt = tick-self.ticks[-1]
            value = self.features[-1]+(min(dt,GAP) if self.repeated else dt)
        if tick>=2**60 or value>=2**60:
            raise ValueError('clock range')
        self.features.append(value)
        self.ticks.append(tick)
        return value


class Supported(Paced):
    """Use only the last closed read and its matching, already received note.

    Unknown and tied observations break the chain. For the optional second
    rule accumulate two distinct failed read classes per service. The sole
    effect on output is to retain q1 as a possibility through further GETs.
    """
    def __init__(self,core,*,retain=False):
        if type(retain) is not bool:
            raise TypeError('explicit policy')
        super().__init__(core)
        self.clock = Continuity()
        self.retain = retain
        self.last = self.pending = None
        self.denied = {}
        self.alert = False

    def clear(self):
        self.denied.clear()
        self.alert = False

    def prior(self,event):
        at,q,seen,notice,change,batch = event
        self.clock.repeated = False
        tied = bool(self.clock.ticks and self.clock.ticks[-1]==at)
        self.pending = at,q,not tied
        if (self.last is None
                or q.method!='GET' or type(q.kind) is not int or not q.kind or tied):
            self.clear()
            return
        stamp,call,status = self.last
        if (q.before!=call.before or len(batch)!=len(seen)
                or (notice is not None and (len(notice)!=2 or notice[1]>=stamp))
                or (change is not None and change.received>=stamp)):
            self.clear()
            return
        matches = [(s,r) for s,r in zip(seen,batch)
                   if s.token==call.token or r.token==call.token]
        if len(matches)!=1:
            self.clear()
            return
        s,r = matches[0]
        if (type(s) is not Seen or type(r) is not Note or type(r.ok) is not bool
                or s.token!=r.token or r.before!=call.before or r.after!=call.before
                or s.after!=r.after or type(s.stamp) is not int or type(r.returned) is not int
                or type(r.received) is not int or s.stamp!=r.received
                or not stamp<=r.returned<=r.received<at or r.ok!=(200<=status<300)):
            self.clear()
            return
        self.clock.repeated = (r.ok and q.service==call.service and
                               call.kind==q.kind and q.kind in (CATALOG,READ_REMOTE))
        if self.retain and status==401 and call.kind in (CATALOG,UNMAPPED):
            bits = self.denied.get(call.service,0) | (1 if call.kind==CATALOG else 2)
            self.denied[call.service] = bits
            self.alert |= bits==3

    def issue(self,event,*,subtype=None):
        if self.disabled:
            return ALL
        try:
            if (self.pending is not None or type(event) is not tuple or len(event)!=6
                    or type(event[1]) is not Call or type(event[1].service) is not int):
                raise ValueError('wrong serial observation')
            self.prior(event)
            mask = super().issue(event,subtype=subtype)
            return mask|2 if self.alert else mask
        except (ValueError,TypeError,AttributeError,OverflowError):
            self.disabled = True
            return ALL

    def finish(self,token,*,authorizations=None,ordinary=None):
        if self.disabled or self.pending is None or self.pending[1].token!=token:
            self.disabled = True
            return False
        stamp,call,distinct = self.pending
        self.pending = self.last = None
        ok = super().finish(token,authorizations=authorizations,ordinary=ordinary)
        if (ok and distinct and call.method=='GET' and type(call.kind) is int and call.kind
                and authorizations is None and type(ordinary) is tuple and len(ordinary)==3
                and type(ordinary[0]) is Result and ordinary[0].token==token
                and ordinary[0].after==call.before and type(ordinary[0].status) is int):
            self.last = stamp,call,ordinary[0].status
        else:
            self.clear()
        return ok
