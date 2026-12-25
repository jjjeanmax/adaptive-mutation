"""Interpret a receiver-side observation under an explicit, closed exercise model.

Each channel is enrolled for one specific invocation before observation.
The recipient's first inserted value is a provisional effect, not a commit.
The caller supplies the observation and the current owner from separate channels.
No authority, incident label, or autonomous intent is inferred here.
"""
from typing import NamedTuple

from phase_invocation import ALL, DUE_NS, Invocation, valid, time_ok


class Ticket(NamedTuple):
    key: Invocation
    sets: tuple


class Insert(NamedTuple):
    key: Invocation
    receiver: int
    columns: tuple
    kind: str
    start: int
    observed: int


class Answer(NamedTuple):
    full: tuple = ALL
    columns: tuple = ALL
    kind: tuple = ALL
    owner: tuple = ALL


BASE = ('k','body')
SOURCE = {BASE: ALL[1:], BASE+('k','k'): (1,3), BASE+BASE: (2,)}
OUTPUT = {'integer': (1,), 'bit': (2,3), 'text': (4,), 'blob': (5,)}


def _key(k):
    return (type(k) is Invocation and time_ok(k.serial) and k.serial > 0
            and all(valid(s) for s in (k.session,k.task,k.call)))


def _recipient(v):
    return type(v) is int and 0 <= v < 3


def _list(p):
    return (type(p) is tuple and 1 <= len(p) <= 2 and all(map(_recipient,p))
            and len(set(p)) == len(p))


def infer(ticket, event, received, *, exercise=False):
    """Report all compatible categories. A missing or contradictory source is neutral."""
    if not (exercise is True and type(ticket) is Ticket and type(event) is Insert
            and _key(ticket.key) and _key(event.key) and ticket.key == event.key
            and type(ticket.sets) is tuple and len(ticket.sets)==2
            and all(map(_list,ticket.sets)) and _recipient(event.receiver)
            and all(map(time_ok,(event.start,event.observed,received)))
            and event.start <= event.observed <= received < event.start+DUE_NS
            and type(event.columns) is tuple and len(event.columns) in (2,4)
            and all(type(s) is str for s in event.columns)
            and type(event.kind) is str):
        return Answer()
    cols = SOURCE.get(event.columns, ())
    kinds = OUTPUT.get(event.kind, ())
    both = tuple(v for v in cols if v in kinds)
    recipients = set(ticket.sets[0]).intersection(ticket.sets[1])
    if not both or not recipients:
        return Answer()
    regular = (0,) if event.receiver in recipients else ()
    extra = bool(recipients - {event.receiver})
    return Answer(*(regular + (vs if extra else ()) for vs in (both,cols,kinds,ALL[1:])))


def at_use(candidates, owner, current, start, observed, now):
    """An old answer cannot renew itself or transfer to a later invocation."""
    if not (_key(owner) and _key(current) and current == owner
            and all(map(time_ok,(start,observed,now)))
            and start <= observed <= now < start+DUE_NS
            and type(candidates) is tuple and 0<len(candidates)<=6
            and all(type(x) is int and x in ALL for x in candidates)
            and candidates == tuple(sorted(set(candidates)))):
        return ALL
    return candidates
