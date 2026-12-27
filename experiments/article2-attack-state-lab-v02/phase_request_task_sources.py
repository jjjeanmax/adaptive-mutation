"""Dual assignment hypotheses for passive service-side inference.

Conditional invariant: one of the two sources gives the correct assignment for
the whole period. Each has its own persistent history even after a conflict.
No choice based on the archive's label or on predicted confidence.
"""
from typing import NamedTuple

from phase_request_task_intake import (TaskStream, Task, UNKNOWN, Receipt, Intake,
                                       valid_job, operation, key)


class Observation(NamedTuple):
    request: str
    method: str
    service: int
    kind: int
    claim: Task | None
    endpoint: Task | None


class Answers(NamedTuple):
    claim: tuple
    endpoint: tuple
    possible: tuple


EMPTY = Answers(UNKNOWN,UNKNOWN,UNKNOWN)


def combine(x,y):
    return tuple(left|right for left,right in zip(x,y,strict=True))


class Attribution:
    """One trusted monotonic namespace. Input order is the supplied group order.

    Workers register one request at a time. Decisions are issued immediately,
    using earlier complete groups. No completion may enter a group in flight.
    At close the adapter supplies all completion records in registration order.
    """
    def __init__(self,model,jobs):
        if (type(jobs) is not tuple or len(jobs)!=2 or not all(valid_job(j) for j in jobs)
                or jobs[0].session!=jobs[1].session or jobs[0].task==jobs[1].task):
            raise ValueError('require distinct tasks in one session')
        self.sources = tuple(TaskStream(model,jobs[0].session) for _ in range(2))
        for st in self.sources:
            for job in jobs:
                if not st.start(job):
                    raise ValueError('bad task')
        self.current = {}
        self.tick = -1
        self.failed = False

    def begin(self,at,q):
        if (self.failed or type(at) is not int or at<0 or at<self.tick or
                (at!=self.tick if self.current else at==self.tick) or len(self.current)>=4096 or
                type(q) is not Observation or not key(q.request) or
                q.request in self.current or q.request in self.sources[0].seen or
                not operation(q.method,q.service,q.kind)):
            self.failed = True
            return EMPTY
        self.tick = at
        votes = []
        for source,who in zip(self.sources,(q.claim,q.endpoint),strict=True):
            if who is not None and (not valid_job(who) or who not in source.active):
                self.failed = True
                return EMPTY
            hist = source.snapshot(who,at)
            votes.append(source.model.infer(hist,q.method,q.service,q.kind))
        result = Answers(*votes,combine(*votes))
        self.current[q.request] = q,result
        return result

    def close(self,records):
        if (self.failed or type(records) is not tuple or not self.current
                or len(records)!=len(self.current)
                or any(type(r) is not tuple or len(r)!=4 or not key(r[0]) for r in records)
                or {r[0] for r in records}!=self.current.keys()):
            self.failed = True
            return False
        for index,st in enumerate(self.sources):
            group = []
            expected = []
            for req,*_ in records:
                q,result = self.current[req]
                who = (q.claim,q.endpoint)[index]
                receipt = None if who is None else Receipt(req,who,self.tick)
                group.append(Intake(req,q.method,q.service,q.kind,receipt,receipt))
                expected.append(result[index])
            if (st.issue(self.tick,tuple(group))!=tuple(expected)
                    or not all(st.finish(r[0],r[1+index],r[3]) for r in records)
                    or not st.close()):
                self.failed = True
                return False
        self.current.clear()
        return True
