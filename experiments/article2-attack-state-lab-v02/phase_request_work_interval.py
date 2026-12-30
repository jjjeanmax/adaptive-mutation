"""Link a repeat to a particular pending submission, using a separate work journal.

A workflow interval is only a hypothesis. No administrative event proves a
security label. issued versions, lifecycle and the action all use one scope.
"""
from collections import defaultdict
from typing import NamedTuple
from phase_request_submission import Fact, available, BACKUP, Match, _time


class Activity(NamedTuple):
    scope: bytes
    worker: bytes
    task: bytes
    start: bool
    occurred: int
    received: int


class Author(NamedTuple):
    fact: Fact
    worker: bytes


class Links(NamedTuple):
    strict: Match
    author: bytes | None
    active: bytes | None
    boundary: bytes | None
    earliest: bytes | None
    latest: bytes | None


def _key(k):
    return type(k) is bytes and bool(k)


def _unique(items):
    return next(iter(items)) if len(items) == 1 else None


def link(facts, authors, work, scope, worker, cutoff, *, complete=False,
         one_shot=False, returned=False, closed=False, work_complete=False):
    """Offer optional suggestions only. strict.unique() ignores them by design.

    A creation is the exact BACKUP (creator) event. Tied last transitions
    cannot establish an active work interval. Time is integral in caller units.
    """
    prefix = tuple(facts)
    candidates = available(prefix, scope, cutoff, complete=complete, one_shot=one_shot,
                           return_after_send=returned, terminal=closed)
    answer = candidates.unique()
    base = Links(candidates, answer, answer, answer, answer, answer)
    if candidates.incomplete or answer is not None or not _key(worker):
        return base
    witness = defaultdict(set)
    possible = candidates.versions
    for a in authors:
        if type(a) is not Author or type(a.fact) is not Fact or not _time(a.fact.received):
            return base
        if a.fact.received >= cutoff:
            continue
        if (not _key(a.worker) or a.fact.kind != BACKUP or a.fact not in prefix):
            return base
        if a.fact.version in possible:
            witness[a.fact.version].add((a.worker, a.fact.occurred))
    if any(len(witness[v]) != 1 for v in possible):
        return base
    info = {v: next(iter(witness[v])) for v in possible}
    same = {v for v, (u, t) in info.items() if u == worker}

    def extreme(fn):
        t = fn(x[1] for x in info.values())
        return _unique({v for v, (_, at) in info.items() if at == t})

    soft = Links(candidates, _unique(same), None, None, extreme(min), extreme(max))
    if work_complete is not True:
        return soft
    by_task = defaultdict(list)
    own = []
    for e in work:
        if type(e) is not Activity or not _time(e.received):
            return soft
        if e.received >= cutoff:
            continue
        if (not _key(e.scope) or e.scope != scope or not _key(e.worker) or not _key(e.task)
                or type(e.start) is not bool or not _time(e.occurred) or e.occurred > e.received):
            return soft
        by_task[e.task].append(e)
        if e.worker == worker:
            own.append(e)

    def following(bound):
        return _unique({v for v in same if info[v][1] > bound})

    if own:
        soft = soft._replace(boundary=following(max(e.occurred for e in own)))
    active = []
    for events in by_task.values():
        last = max(e.occurred for e in events)
        tail = [e for e in events if e.occurred == last]
        if any(e.worker == worker and e.start for e in tail):
            if len(tail) != 1:
                return soft
            active.append(last)
    if len(active) != 1:
        return soft
    return soft._replace(active=following(active[0]))
