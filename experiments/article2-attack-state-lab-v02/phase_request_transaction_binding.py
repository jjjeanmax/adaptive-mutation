"""Passive binding to an already open local transaction, not phase or control.

The source must own the current per-line revision and hold it through use.
A monitor cannot deduce a missing revision or verify a coherent false report.
A new attempt or a replacement of the task requires a distinct binding.
"""
from typing import NamedTuple

UNKNOWN = 0


class Binding(NamedTuple):
    session: int
    task: int
    attempt: int
    resource: int
    version: int
    recipient: int


class Event(NamedTuple):
    key: Binding
    revision: int
    second: int
    destination: int
    arrived: int


class Answers(NamedTuple):
    timestamp: int
    last: int
    revision: int


UNRESOLVED = Answers(UNKNOWN, UNKNOWN, UNKNOWN)


def natural(x):
    return type(x) is int and x >= 0


def allowed(key):
    return type(key) is Binding and all(natural(x) and x for x in key)


def resolve(key, events, revision, at):
    """Select an assignment, retaining unknown if the relevant evidence conflicts.

    Inputs are the live attempt binding, a finite batch in receipt order,
    the independent transaction revision (possibly unavailable), and the
    monotone instant of the read. All events are committed observations.
    """
    if not (allowed(key) and natural(at) and type(events) is tuple):
        return UNRESOLVED
    last = moment = -1
    recent = set()
    outcomes = set()
    answer = UNKNOWN
    for event in events:
        if type(event) is not Event or not natural(event.arrived):
            return UNRESOLVED
        if event.arrived >= at:
            continue
        if not allowed(event.key):
            return UNRESOLVED
        if event.key != key:
            continue
        if not (natural(event.revision) and event.revision and natural(event.second)
                and event.second <= event.arrived // 1_000_000_000
                and natural(event.destination) and event.destination in (1, 2)):
            return UNRESOLVED
        if event.arrived >= last:
            last, answer = event.arrived, event.destination
        if event.second > moment:
            recent.clear()
            moment = event.second
        if event.second == moment:
            recent.add(event.destination)
        if natural(revision) and revision == event.revision:
            outcomes.add(event.destination)
    return Answers(next(iter(recent)) if len(recent) == 1 else UNKNOWN,
                   answer, next(iter(outcomes)) if len(outcomes) == 1 else UNKNOWN)
