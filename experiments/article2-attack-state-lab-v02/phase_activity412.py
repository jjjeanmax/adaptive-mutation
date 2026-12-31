"""Passive activity guard for a specific execution, never a phase classifier.

A start notice may concern an invocation which has not started running yet.
The lag is an empirical abstention interval, not a certificate of activity.
Caller establishes the scope of each process, its clock and coverage.
All observations are immutable; an output carries no authorization.
"""
from typing import NamedTuple
from phase_task_completion import Task, _valid
from phase_request_history import ALL

IDLE, RUNNING, UNCERTAIN = 1, 2, 3


class Receipt(NamedTuple):
    task: Task
    happened: int
    arrived: int


class Activity(NamedTuple):
    states: int
    phases: int
    automatic_defender_action_authorized: bool = False


def tick(x):
    return type(x) is int and x >= 0


def lag95(pairs):
    """One (announced, started) pair per distinct calibration invocation."""
    lags = []
    for notice, start in pairs:
        if not (tick(notice) and tick(start)):
            raise ValueError('invalid calibration timestamp')
        lags.append(start-notice)
    if not lags:
        raise ValueError('empty calibration')
    return max(0, sorted(lags)[(95*len(lags)-1)//100])


def eligible(task, row, at, margin):
    if row is None:
        return None
    if type(row) is not Receipt or not tick(row.arrived):
        raise ValueError('unusable receipt')
    if row.arrived + 2*margin >= at:
        return None
    if (not _valid(row.task) or row.task != task or not tick(row.happened)
            or row.happened > row.arrived):
        raise ValueError('mismatched or inconsistent event')
    return row.happened


def assess(task, at, notice, answer, lag, *, phases=ALL, margin=0,
           complete_binding=False):
    """No lifetime extension from the phase, another task or a missing notice.

    Assumes the recorded answer retires this execution. Do not bind a
    background process or descendants to the parent response. Missing or
    ambiguous activity removes previous phase precision, including q0.
    """
    unsure = Activity(UNCERTAIN, ALL)
    if not (complete_binding is True and _valid(task) and tick(at) and tick(lag)
            and tick(margin) and type(phases) is int and 1 <= phases <= ALL):
        return unsure
    try:
        start = eligible(task, notice, at, margin)
        end = eligible(task, answer, at, margin)
    except ValueError:
        return unsure
    if end is not None:
        if start is not None and end < start:
            return unsure
        return Activity(IDLE, ALL)
    if start is not None and start + lag + 2*margin < at:
        return Activity(RUNNING, phases)
    return unsure
