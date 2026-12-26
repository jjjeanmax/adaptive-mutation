"""Passive allocation evidence attached to an existing task.

Two matching declarations can have a common origin. They do not prove
purpose, authorization or execution. Only a separate subsequent observation
can test the prediction. Never discard phases on account of a declaration.
"""
from typing import NamedTuple
from phase_request_history import key
from phase_task_completion import Task


class Allocation(NamedTuple):
    task: Task
    areas: frozenset
    received: int | None


class Prediction(NamedTuple):
    conditional: frozenset
    available: frozenset
    reason: str


def _time(value):
    return type(value) is int and value>=0


def assigned(task, scheduler, job, *, at, margin=0):
    """Report structural compatibility separately from evidence available now.

    Use canonical path-component tags, not arbitrary string prefixes.
    The two inputs must be independently bound to this same task version.
    An empty output means unknown, never a proof that nothing is permitted.
    """
    empty = frozenset()
    if type(task) is not Task or not all(map(key,task)) or not _time(at) or not _time(margin):
        return Prediction(empty,empty,'invalid')
    for record in (scheduler,job):
        if (type(record) is not Allocation or type(record.task) is not Task
                or record.task!=task or type(record.areas) is not frozenset or not record.areas
                or not all(map(key,record.areas))
                or (record.received is not None and not _time(record.received))):
            return Prediction(empty,empty,'unbound')
    if any(x.received is not None and x.received+2*margin>=at for x in (scheduler,job)):
        return Prediction(empty,empty,'late')
    if scheduler.areas!=job.areas:
        return Prediction(empty,empty,'conflict')
    if scheduler.received is None or job.received is None:
        return Prediction(job.areas,empty,'unmeasured')
    return Prediction(job.areas,job.areas,'matched')
