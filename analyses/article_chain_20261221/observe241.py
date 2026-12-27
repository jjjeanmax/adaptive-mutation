"""Passive per-worker registration. No role, purpose, current result or reference label."""
from typing import NamedTuple

from guard240 import Session as Previous
from observe239 import GAP, fields, ident, job, num, operation, require


class Seat(NamedTuple):
    generation: int
    owner: tuple
    available: int
    until: int


class Work(NamedTuple):
    slot: str
    generation: int
    entered: int
    available: int
    until: int
    signature: tuple


class Session(Previous):
    """Each seat has a monotonically increasing generation within one session.

    The executor must supply its registration independently of the sender.
    A work event identifies the actual seat, not the intended attempt.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.seats = {}
        self.work = {}
        self.occupants = {}
        self.locations = {}
        self.authority = {}

    def feed(self, row):
        require(not self.failed)
        if type(row) is not dict or row.get('op') not in ('seat','work'):
            return super().feed(row)
        self.failed = True
        require(row.get('session')==self.session)
        at, issued, until = num(row['at']), num(row['issued']), num(row['until'])
        require(at>=self.last and issued<=at and issued<until)
        slot = ident(row['slot'])
        generation = num(row['generation'],1)
        if row['op']=='seat':
            fields(row,'op session at issued until slot generation task version attempt')
            owner = job(row)
            old = self.seats.get(slot)
            require(owner not in self.ended and owner not in self.occupants)
            if old:
                require(generation>old.generation and issued>old.available+self.margin)
                self.occupants.pop(old.owner)
                for key in self.locations.pop((slot,old.generation),()):
                    if key in self.valid_until:
                        self.valid_until[key] = min(self.valid_until[key],issued)
                self.diagnostics['seat_changes'] += 1
            self.seats[slot] = Seat(generation,owner,at,until)
            self.occupants[owner] = slot
        else:
            fields(row,'op session at issued until slot generation token method service before kind')
            token = ident(row['token'])
            require(token not in self.seen)
            method, service, kind = row['method'], num(row['service']), row['kind']
            require(operation(method,service,kind))
            signature = method,service,ident(row['before']),kind
            self.work.setdefault(token,[]).append(
                Work(slot,generation,issued,at,until,signature))
        self.last = at
        self.failed = False
        return []

    def _resolve(self, call, at):
        token = call['token']
        rows = self.work.pop(token,())
        sent = self.assigned.get(token,())
        intake = self.received.get(token,())
        status, original, limit = super()._resolve(call,at)
        if status in ('conflict','ended','late'):
            return status,None,0
        if not rows:
            self.diagnostics['no_work'] += 1
            return 'absent',None,0
        w = rows[0]
        if len(rows)!=1 or w.signature!=tuple(call[k] for k in ('method','service','before','kind')):
            self.diagnostics['work_conflict'] += 1
            return 'conflict',None,0
        seat = self.seats.get(w.slot)
        if seat is None or seat.generation!=w.generation:
            self.diagnostics['unknown_generation'] += 1
            return 'conflict',None,0
        if seat.owner in self.ended:
            return 'ended',None,0
        if not sent:
            return 'absent',None,0
        record = sent[0]
        if seat.owner!=record[0]:
            # None of the disagreeing owners can certify the request.
            self.expected.pop(token,None)
            self.diagnostics['work_conflict'] += 1
            return 'conflict',None,0
        deadline = min(seat.until, w.until, record[3],
                       min(record[1], w.entered, call['available'])+GAP)
        if intake:
            require(status=='source' and original==seat.owner)
            deadline = min(deadline,limit)
        if (max(seat.available,record[1])+self.margin>=w.entered or
            max(w.available,record[2])+self.margin>=at or at+self.margin>=deadline):
            self.diagnostics['work_late'] += 1
            return 'late',None,0
        if not self.gap:
            tag = (w.slot,w.generation)
            self.authority[token] = tag
            self.locations.setdefault(tag,[]).append((self.session,token))
            self.diagnostics['work_confirmed' if intake else 'work_recovered'] += 1
        return 'source',seat.owner,deadline

    def active(self, owner, token, at):
        if not super().active(owner,token,at):
            return False
        slot, generation = self.authority[token]
        current = self.seats[slot]
        return current.generation==generation and current.owner==owner
