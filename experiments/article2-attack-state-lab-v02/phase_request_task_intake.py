"""Passive task-scoped use of the frozen handler model, per trusted session.

Two receipt sources are supplied by the caller. Equal receipts do not prove
that their origins are independent. IDs select histories, never features.
A complete registration group uses a single prior snapshot. Its completions
can arrive in any order. Keep a separate observer per session and period.
"""
from typing import NamedTuple

from phase_request_history import key
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, status_ok
from phase_request_handler_history import HandlerPhase, COUNT, signature


UNKNOWN = (ALL,ALL)  # common model threshold followed by the fixed 0.81


class Task(NamedTuple):
    session: str
    task: str
    generation: int


class Receipt(NamedTuple):
    request: str
    job: Task
    available: int


class Intake(NamedTuple):
    request: str
    method: str
    service: int
    kind: int
    primary: Receipt | None
    secondary: Receipt | None


class History(NamedTuple):
    rows: tuple = ()
    updated: int = -1
    revision: int = 0


def valid_job(x):
    return (type(x) is Task and key(x.session) and key(x.task)
            and type(x.generation) is int and x.generation>0)


def operation(method,service,kind):
    return (type(method) is str and method in METHOD and type(service) is int
            and service>=0 and type(kind) is int and 0<=kind<COUNT)


class TaskModel:
    """Precompute all choices for a fixed service vocabulary, without current input."""
    def __init__(self,model):
        self.model = HandlerPhase(model)

    def infer(self,history,method,service,kind):
        if history is None or not operation(method,service,kind):
            return UNKNOWN
        x = signature(history,method,service,kind)
        _,fixed,common,_ = self.model.decisions({(x,None)},kind)
        return common,fixed

    def prepare(self,history,services):
        if type(services) is not int or not 1<=services<=32:
            raise ValueError('service count')
        return {(method,s,k):self.infer(history,method,s,k) for method in METHOD
                for s in range(services) for k in range(COUNT)}


class TaskStream:
    """One bounded group in flight. Overlapping inputs never wait for a return.

    The caller groups concurrent requests, sequences complete groups, and
    records their receipt on a monotone clock. Missing status is distinct
    from a missing return. After loss of ordering start a new trusted period.
    """
    def __init__(self,model,session):
        if not key(session):
            raise ValueError('session')
        self.model = model
        self.session = session
        self.active = {}
        self.high = {}
        self.seen = set()
        self.pending = {}
        self.done = {}
        self.tick = -1
        self.broken = False

    def start(self,job):
        if (self.broken or self.pending or not valid_job(job) or job.session!=self.session
                or job.generation<=self.high.get(job.task,0)
                or len(self.active)>=2 or any(x.task==job.task for x in self.active)):
            return False
        self.active[job] = History()
        self.high[job.task] = job.generation
        return True

    def retire(self,job):
        if not valid_job(job) or job not in self.active:
            return False
        del self.active[job]
        return True

    def history(self,job,at):
        if (self.broken or not valid_job(job) or type(at) is not int or at<0
                or at<self.tick or job not in self.active):
            return None
        state = self.active[job]
        if state.updated<0 or at-state.updated>GAP:
            return ()
        return state.rows

    def _bound(self,item):
        x,y = item.primary,item.secondary
        for receipt in (x,y):
            if (type(receipt) is not Receipt or not valid_job(receipt.job)
                    or not key(receipt.request) or receipt.request!=item.request
                    or type(receipt.available) is not int or not 0<=receipt.available<=self.tick):
                return None
        if x.job!=y.job or x.job not in self.active:
            return None
        return x.job

    def snapshot(self,job,at):
        hist = self.history(job,at)
        if hist is not None and self.active[job].updated<0 and any(
                x.updated>=0 for x in self.active.values()):
            return None
        return hist

    def issue(self,at,group):
        if type(group) is not tuple or not 1<=len(group)<=4096:
            self.broken = True
            return ()
        if (self.broken or self.pending or type(at) is not int or at<=self.tick
                or any(type(q) is not Intake or not key(q.request) or q.request in self.seen
                       or not operation(q.method,q.service,q.kind) for q in group)
                or len({q.request for q in group})!=len(group)):
            self.broken = True
            return (UNKNOWN,)*len(group)
        self.tick = at
        answers = []
        for q in group:
            job = self._bound(q)
            self.seen.add(q.request)
            self.pending[q.request] = (job,q)
            hist = self.snapshot(job,at)
            answers.append(self.model.infer(hist,q.method,q.service,q.kind))
        return tuple(answers)

    def finish(self,request,job,status):
        if (self.broken or not key(request) or request not in self.pending
                or request in self.done or not valid_job(job) or job not in self.active
                or (status is not None and not status_ok(status))):
            return False
        expected,q = self.pending[request]
        if expected is not None and expected!=job:
            return False
        # The close record is a separately trusted observation. A missing
        # receipt at intake may be resolved after issue, never retroactively.
        self.done[request] = (job,status)
        return True

    def close(self):
        if (self.broken or not self.pending or self.done.keys()!=self.pending.keys()
                or any(job not in self.active for job,_ in self.done.values())):
            self.broken = True
            return False
        for req,(_,q) in self.pending.items():
            job,status = self.done[req]
            sign = 0 if status is None else 1 if 200<=status<300 else 2
            row = (METHOD[q.method],sign,q.service*COUNT+q.kind)
            rows = (*self.history(job,self.tick),row)[-DEPTH:]
            self.active[job] = History(rows,self.tick,self.active[job].revision+1)
        self.pending.clear()
        self.done.clear()
        return True
