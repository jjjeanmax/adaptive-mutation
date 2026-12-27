"""Passive two-seat reducer with a single history per execution attempt.

This is a fixed-enrolment local profile. A trusted adapter supplies groups in
order, authenticates sources and serializes worker observations, use, close and
revocation. A frame is a live local reference, never a deserialized claim.
Assignment, intake and work are observations, not proof of intent. No actions.
"""
import re
from typing import NamedTuple

from phase_request_attempt_history import AttemptHistory
from phase_request_execution_frame import ExecutionFrames
from phase_request_opening_scope import Change
from phase_request_task_intake import UNKNOWN, operation
from phase_request_worker_history import Call, Result, GAP


class Answer(NamedTuple):
    main: int
    fixed: int
    index: int  # -1 means no verified binding
    until: int


EMPTY = Answer(*UNKNOWN, -1, 0)
NAME = re.compile(r'[A-Za-z0-9_.-]{1,128}').fullmatch
FIELDS = {entry.split()[0]:set('op session at'.split()+entry.split()[1:]) for entry in (
    'seat issued until slot generation task version attempt',
    'work issued until slot generation token method service before kind',
    'bind issued until token method service task version attempt',
    'accept issued until token method service task version attempt',
    'issue calls receipts change',
    'close results')}
CALL = set('token before method service kind available'.split())
CLOSE = set('token before after status joined witness task version attempt'.split())
ACK = {'token','after','available'}
NOTICE = {'service','ended','available'}


def require(ok):
    if not ok:
        raise ValueError('bad execution observation')


def natural(value):
    return type(value) is int and 0 <= value < 1<<63


def name(value):
    return type(value) is str and NAME(value) is not None


def identity(row):
    task, version, attempt = row['task'],row['version'],row['attempt']
    require(name(task) and natural(version) and version and name(attempt))
    return task,version,attempt


class FixedSession:
    """One local monotonic clock with no clock uncertainty, two immutable jobs.

    Invalid stream: stop using state and reply with all phases for each
    supplied position, including on subsequent groups. Reset requires
    re-enrolment. Missing execution evidence affects just that position.
    """
    def __init__(self, seats, model, operands, opened):
        require(len(seats)==len(operands)==2 and natural(opened))
        self.session = seats[0]['session']
        require(name(self.session))
        self.registry = ExecutionFrames()
        self.slots = {}
        self.jobs = {}
        self.frames = []
        self.seats = []
        self.last = -1
        for index,(seat,operand) in enumerate(zip(seats,operands)):
            require(type(seat) is dict and seat.keys()==FIELDS['seat']
                    and seat['op']=='seat' and seat['session']==self.session)
            issued, stamp, until = seat['issued'],seat['at'],seat['until']
            require(natural(issued) and natural(stamp) and natural(until)
                    and issued<=stamp<opened<until and self.last<=stamp)
            slot, gen = seat['slot'],seat['generation']
            owner = identity(seat)
            require(name(slot) and slot not in self.slots and owner not in self.jobs)
            self.frames.append(self.registry.open(slot,gen,operand,opened))
            self.jobs[owner] = self.slots[slot] = index
            self.seats.append((stamp,until))
            self.last = stamp
        self.frames = tuple(self.frames)
        self.last = opened
        self.histories = (AttemptHistory(model),AttemptHistory(model))
        self.seen = set()
        self.retired = set()
        self.receipts = {}
        self.live = {}
        self.notice = None
        self.pending = None
        self.active = {}
        self.failed = False

    def stop(self):
        self.failed = True
        self.active.clear()
        self.pending = None

    def issue(self, events, samples):
        """One (frame, operand, time) or None per call, before decision time."""
        try:
            calls = events[-1]['calls']
            require(type(calls) is list and 0<len(calls)<=4096)
        except (KeyError,IndexError,TypeError,ValueError):
            self.stop()
            return ()
        if not self.failed:
            try:
                return self._issue(events,calls,samples)
            except (KeyError,IndexError,TypeError,ValueError,AttributeError,OverflowError):
                self.stop()
        return (EMPTY,)*len(calls)

    def _issue(self, events, calls, samples):
        require(self.pending is None and len(samples)==len(calls))
        row = events[-1]
        cut = row['at']
        require(type(row) is dict and row.keys()==FIELDS['issue'] and row['op']=='issue'
                and row['session']==self.session and natural(cut) and cut>self.last)
        # One entry per source and token. Do not select one of several records.
        docs = {'bind':{},'accept':{},'work':{}}
        stamp = self.last
        for e in events[:-1]:
            op,token = e['op'],e['token']
            table = docs[op]
            at, issued, until = e['at'],e['issued'],e['until']
            require(type(e) is dict and e.keys()==FIELDS[op] and e['session']==self.session
                    and name(token) and token not in table and natural(at)
                    and natural(issued) and natural(until) and stamp<=at<=cut
                    and self.last<=issued<=at and issued<until)
            table[token] = e
            stamp = at
        require(type(row['receipts']) is list)
        for rec in row['receipts']:
            available = rec['available']
            require(type(rec) is dict and rec.keys()==ACK and name(rec['token'])
                    and name(rec['after']) and natural(available))
            alias, old = self.receipts.pop(rec['token'])
            require(rec['after']==alias and old<=available<cut)
        if row['change'] is not None:
            c = row['change']
            require(type(c) is dict and c.keys()==NOTICE and self.notice is None
                    and all(map(natural,c.values())) and c['ended']<=c['available']<cut)
            self.notice = Change(c['service'],c['ended'],c['available'])
            for hist in self.histories:
                hist.interrupt()
        groups = [[],[]]
        indices, issued, answers = [],[],[]
        for j,call in enumerate(calls):
            token,before,method,service,kind,available = (call['token'],call['before'],
                call['method'],call['service'],call['kind'],call['available'])
            require(type(call) is dict and call.keys()==CALL and name(token)
                    and token not in self.seen and name(before) and before not in self.retired
                    and natural(available) and self.last<=available<cut and operation(method,service,kind))
            self.seen.add(token)
            q = Call(token,before,method,service,kind)
            issued.append(q)
            first = docs['bind'].pop(token,None)
            receipt = docs['accept'].pop(token,None)
            work = docs['work'].pop(token,None)
            index, deadline = self._bound(q,available,first,receipt,work,samples[j],cut)
            # Keep the independent frame constraint even if no prediction
            # was issued. A conflicting provider cannot reassign the closure.
            closing = index
            if index<0:
                local = None
                if samples[j] is not None:
                    f,operand,t = samples[j]
                    if (natural(t) and self.last<=t<cut and self.registry.current(f)
                            and f.operand is operand and f.opened<t):
                        local = self.slots[f.slot]
                if local is not None:
                    closing = local
                elif first is not None:
                    closing = self.jobs[identity(first)]
                else:
                    require(before in self.live)
                    closing = self.live[before]
                if local is None:
                    if receipt is not None:
                        require(self.jobs[identity(receipt)]==closing)
                    if work is not None:
                        require(self.slots[work['slot']]==closing)
            indices.append(closing)
            answers.append(EMPTY if index<0 else Answer(*UNKNOWN,index,deadline))
            if index>=0:
                groups[index].append((j,q))
        require(not any(docs.values()))
        for index,group in enumerate(groups):
            if not group:
                continue
            hist = self.histories[index]
            if hist.last<0 or cut-hist.last>GAP:
                continue
            values = hist.estimate(cut,[q for _,q in group],self.notice)
            for (j,q),pair in zip(group,values,strict=True):
                if self.live.get(q.before)==index:
                    answer = Answer(*pair,index,answers[j].until)
                    answers[j] = answer
                    if answer.main.bit_count()==1:
                        self.active[q.token] = answer
        self.pending = cut,issued,indices
        self.last = cut
        return tuple(answers)

    def _bound(self, q, available, first, receipt, work, sample, cut):
        if first is None or work is None or sample is None:
            return -1,0
        index = self.jobs.get(identity(first))
        if (index is None or first['method']!=q.method or first['service']!=q.service
                or not natural(first['service']) or first['at']>=cut):
            return -1,0
        f,operand,observed = sample
        expected = self.frames[index]
        # Samples from the worker have already been taken at entry, and are
        # replayed here in observation order. Equal times within a group are OK.
        if (f is not expected or not natural(observed) or not natural(work['generation'])
                or not natural(work['service']) or not natural(work['kind'])
                or expected.slot!=work['slot'] or expected.generation!=work['generation']
                or observed<self.last or not self.registry.check(f,operand,observed,0)
                or not max(first['issued'],expected.opened)<work['issued']<observed<cut
                or work['at']>=cut or work['method']!=q.method or work['service']!=q.service
                or work['before']!=q.before or work['kind']!=q.kind):
            return -1,0
        until = min(self.seats[index][1],first['until'],work['until'],
                    min(first['issued'],work['issued'],available)+GAP)
        if receipt is not None:
            if (identity(receipt)!=identity(first) or receipt['method']!=q.method
                    or not natural(receipt['service']) or receipt['service']!=q.service
                    or not first['issued']<receipt['issued']<=receipt['at']<cut):
                return -1,0
            until = min(until,receipt['until'],receipt['issued']+GAP)
        return (index,until) if cut<until else (-1,0)

    def usable(self, token, frame, operand, at):
        # The consumer and the executor must be serialized for actual use.
        if self.failed or not name(token) or not natural(at) or at<self.last:
            return False
        self.last = at
        reply = self.active.get(token)
        return bool(reply is not None and self.pending[0]<at<reply.until
                    and frame is self.frames[reply.index]
                    and self.registry.check(frame,operand,at,0))

    def close(self, row):
        if self.failed:
            return False
        try:
            self._close(row)
            return True
        except (KeyError,IndexError,TypeError,ValueError,AttributeError,OverflowError):
            self.stop()
            return False

    def _close(self, row):
        tick,issued,indices = self.pending
        require(type(row) is dict and row.keys()==FIELDS['close'] and row['op']=='close'
                and row['session']==self.session and natural(row['at']) and self.last<=row['at']
                and type(row['results']) is list)
        groups = [[],[]]
        for q,index,res in zip(issued,indices,row['results'],strict=True):
            owner = self.jobs[identity(res)]
            alias,after = res['before'],res['after']
            status,joined,witness = res['status'],res['joined'],res['witness']
            require(type(res) is dict and res.keys()==CLOSE and res['token']==q.token
                    and (index<0 or index==owner) and name(alias) and name(after)
                    and alias==q.before
                    and alias not in self.retired and after not in self.retired
                    and type(joined) is bool and (witness is None or type(witness) is bool)
                    and (status is None or (natural(status) and 100<=status<600)))
            prior = self.live.pop(alias,None)
            require((prior is None or prior==owner) and after not in self.live
                    and owner not in self.live.values())
            if alias!=after:
                self.retired.add(alias)
            self.live[after] = owner
            self.receipts[q.token] = after,tick
            groups[owner].append((q,Result(q.token,after,status,joined),witness))
        for index,group in enumerate(groups):
            if group:
                self.histories[index].close(tick,group)
        self.last = row['at']
        self.active.clear()
        self.pending = None
