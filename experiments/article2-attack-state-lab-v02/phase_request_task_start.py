"""Passive two-task history selection, no authorization or phase from a start.

One dispatcher per epoch. Two trusted serial worker channels, unique initial
aliases and tokens. A Start is attested by the local worker at first use,
not a scheduling timestamp. The receiver timestamps it in a common clock.
Missing history must be reported, including drops before the first call.
"""
from typing import NamedTuple

from phase_request_arrival import Call
from phase_request_history import key
from phase_request_ingress import ALL, reconcile
from phase_request_intake_history import IntakeHistory


class Task(NamedTuple):
    work: str
    attempt: int
    worker: str
    initial: str
    assigned: int


class Start(NamedTuple):
    task: Task
    token: str
    entered: int
    received: int


class Answer(NamedTuple):
    mask: int
    verified: bool


def _task(t):
    return (type(t) is Task and key(t.work) and key(t.initial) and key(t.worker)
            and type(t.attempt) is int and t.attempt > 0
            and type(t.assigned) is int and t.assigned >= 0)


def _origin(task, token, starts, at):
    if type(starts) is not tuple or len(starts) != 1:
        return False
    s = starts[0]
    return (type(s) is Start and _task(s.task) and s.task == task
            and key(s.token) and s.token == token
            and type(s.entered) is int and type(s.received) is int
            and task.assigned < s.entered <= s.received < at)


class TaskStart:
    """Track first request and key continuity separately for two tasks.

    Both 326C estimates consume the same observations. Never replay a
    previous forecast as evidence. A lost origin cannot later qualify.
    """

    def __init__(self, ingress, kind_table, tasks):
        if (type(tasks) is not tuple or len(tasks) != 2 or not all(map(_task,tasks))
                or any(getattr(tasks[0],k)==getattr(tasks[1],k)
                       for k in ('work','worker','initial'))):
            raise ValueError('two independent registered tasks required')
        self.history = IntakeHistory(ingress, kind_table)
        self.alias = {task:task.initial for task in tasks}
        self.used = set(self.alias.values())
        self.index = dict.fromkeys(tasks,0)
        self.verified = dict.fromkeys(tasks, False)
        self.pending = None
        self.last = -1
        self.broken = False
        self.interrupted = False

    def _fail(self):
        self.broken = True
        self.verified = dict.fromkeys(self.alias, False)
        self.pending = None
        raise ValueError('broken task binding')

    def issue(self, task, position, event, *, starts=(), subtype=None):
        if (self.broken or self.pending is not None or not _task(task)
                or task not in self.alias or type(position) is not int or position < 1
                or type(event) is not tuple or len(event) != 6
                or type(event[0]) is not int or event[0] < self.last
                or event[0] <= task.assigned or type(event[1]) is not Call
                or event[1].before != self.alias[task] or not key(event[1].before)
                or not key(event[1].token) or position <= self.index[task]):
            self._fail()
        self.last = event[0]
        if position == 1:
            self.verified[task] = _origin(task,event[1].token,starts,self.last)
        elif position != self.index[task]+1 or type(starts) is not tuple or starts:
            # Unknown initial history can still contain verified later
            # openings. An interior gap invalidates even those openings.
            # The shared base also uses cross-line information.
            if self.index[task] and (position != self.index[task]+1 or self.verified[task]):
                self.interrupted = True
            self.verified[task] = False
        self.index[task] = position
        self.pending = task, event[1]
        try:
            result = self.history.issue(event,subtype=subtype)
        except Exception:
            self.broken = True
            raise
        if self.history.disabled or self.interrupted:
            self.verified = dict.fromkeys(self.alias, False)
            return Answer(ALL,False)
        verified = self.verified[task]
        return Answer(result.complete if verified else result.unknown, verified)

    def finish(self, token, *, authorizations=None, ordinary=None):
        if self.broken or self.pending is None:
            self._fail()
        task, q = self.pending
        if not key(token) or q.token != token:
            self._fail()
        self.pending = None
        try:
            ok = self.history.finish(token,authorizations=authorizations,ordinary=ordinary)
        except Exception:
            self.broken = True
            raise
        if not ok or self.history.disabled:
            self.broken = True
            self.verified = dict.fromkeys(self.alias, False)
            return False
        if authorizations is not None:
            response = reconcile(q,authorizations)
            if response is None:
                self._fail()
            after = response[0].after
            if after != q.before:
                if after in self.used:
                    self._fail()
                self.alias[task] = after
                self.used.add(after)
        return True
