"""Passive binding to an occurrence of a revision, never an incident detector.

An authenticated adapter supplies one prefix per (project, ref), a separate
launch record for this task, and optionally an exclusive context witness
scoped to one occurrence AND one attempt. A complete prefix through launch
is an external assumption. Only a fixed-at-launch task may use this profile.
"""
from dataclasses import dataclass

from .relation import natural


def _text(x):
    return type(x) is str and bool(x.strip())


@dataclass(frozen=True)
class Change:
    token: str
    before: str
    after: str
    mode: str
    at: int
    received: int


@dataclass(frozen=True)
class Prefix:
    project: str
    ref: str
    changes: tuple[Change, ...]
    through: int
    received: int
    complete: bool


@dataclass(frozen=True)
class Launch:
    project: str
    ref: str
    revision: str
    binding: tuple
    at: int
    received: int
    # If independently recorded at dispatch, identifies a particular push.
    token: str | None = None
    workflow: str | None = None
    run: str | None = None
    attempt: int | None = None


@dataclass(frozen=True)
class Match:
    status: str
    mode: str | None = None
    token: str | None = None
    later_change_seen: bool | None = None


MODES = frozenset(("pr_merge", "merge_queue_merge", "branch_creation", "branch_deletion",
                   "push", "force_push"))


def _key(k):
    return type(k) is tuple and len(k) == 6 and all(map(_text, k))


def possible_last(rows):
    """Right vertices available for the last row in any full injection.

    First cover all previous rows. In this matching each unmatched right
    vertex is free. Moving a row into a free vertex frees its former match.
    Their alternating closure gives all and only feasible free vertices.
    """
    if (type(rows) is not tuple or not rows or len(rows) > 256 or
            any(type(r) is not frozenset or len(r) > 4096 or
                any(not natural(i) or i >= 4096 for i in r) for r in rows)):
        raise ValueError("invalid candidate graph")
    owner, chosen, adjacent = {}, {}, {}
    for start, row in enumerate(rows[:-1]):
        for vertex in row:
            adjacent.setdefault(vertex, []).append(start)
        via = {}
        todo = [start]
        for task in todo:
            for v in rows[task]:
                if v in via:
                    continue
                via[v] = task
                if v not in owner:
                    # Walk back to the row lacking an assignment.
                    while True:
                        t = via[v]
                        old = chosen.get(t)
                        owner[v], chosen[t] = t, v
                        if old is None:
                            break
                        v = old
                    break
                todo.append(owner[v])
            else:
                continue
            break
        else:
            return frozenset()
    free = (adjacent.keys() | rows[-1]) - owner.keys()
    frontier = list(free)
    for vertex in frontier:
        for i in adjacent.get(vertex, ()):
            if chosen[i] not in free:
                free.add(chosen[i])
                frontier.append(chosen[i])
    return frozenset(free & rows[-1])


@dataclass(frozen=True)
class Dispatches:
    """Trusted statement for a single queue, one first run per occurrence.

    Older launches may be missing. Every included launch must be a distinct
    first run in the same scope. The consumer must authenticate the policy.
    """
    previous: tuple[Launch, ...]
    received: int
    one_per_change: bool


def _prior_edges(launch, prefix, dispatches, tick):
    if (type(dispatches) is not Dispatches or type(dispatches.previous) is not tuple
            or len(dispatches.previous) > 255 or len(prefix.changes) > 4096
            or not natural(dispatches.received)
            or not launch.received <= dispatches.received < tick
            or dispatches.one_per_change is not True):
        return None
    ids, keys, rows = set(), set(), []
    for pos, item in enumerate((*dispatches.previous, launch)):
        if (type(item) is not Launch or not _key(item.binding)
                or item.binding[:5] != launch.binding[:5] or item.binding in keys
                or item.attempt != 1 or type(item.attempt) is not int
                or not all(map(_text, (item.workflow, item.run, item.project, item.ref,
                                       item.revision)))
                or item.run in ids or item.token is not None and not _text(item.token)
                or (item.project, item.ref, item.workflow) !=
                   (launch.project, launch.ref, launch.workflow)
                or not natural(item.at) or not natural(item.received)
                or not item.at <= item.received <= dispatches.received
                or pos < len(dispatches.previous) and item.at >= launch.at):
            raise ValueError("unscoped or repeated dispatch")
        ids.add(item.run)
        keys.add(item.binding)
        if pos == len(dispatches.previous):
            break
        choices = set()
        for i, e in enumerate(prefix.changes):
            if (e.mode != "branch_deletion" and e.after == item.revision
                    and item.token in (None, e.token)):
                if e.at == item.at:
                    raise ValueError("unknown dispatch order")
                if e.at < item.at:
                    choices.add(i)
        rows.append(frozenset(choices))
    return tuple(rows)


def match(key, launch, prefix, tick, dispatches=None):
    """Infer a unique earlier trigger, assuming a monitored branch push.

    No bound on queuing delay is assumed. The most recent arrival of the
    revision need not be the one that queued the job. Without an explicit
    occurrence id, even a complete prefix may leave multiple candidates.
    """
    if (not natural(tick) or not _key(key) or type(launch) is not Launch
            or not _key(launch.binding) or launch.binding != key
            or type(launch.attempt) is not int or launch.attempt != 1
            or not all(map(_text, (launch.project, launch.ref, launch.revision,
                                   launch.run, launch.workflow)))
            or launch.token is not None and not _text(launch.token)
            or not natural(launch.at) or not natural(launch.received)
            or not launch.at <= launch.received < tick):
        return Match("no_launch")
    if (type(prefix) is not Prefix or type(prefix.changes) is not tuple
            or not all(map(_text, (prefix.project, prefix.ref)))
            or (prefix.project, prefix.ref) != (launch.project, launch.ref)
            or not natural(prefix.through) or not natural(prefix.received)
            or not launch.at <= prefix.through <= prefix.received < tick
            or prefix.complete is not True):
        return Match("unsealed")
    prev = None
    seen = set()
    eligible = []
    tied = False
    for i, e in enumerate(prefix.changes):
        if (type(e) is not Change or not all(map(_text, (e.token, e.before, e.after, e.mode)))
                or e.mode not in MODES or e.token in seen or e.before == e.after
                or not natural(e.at) or not natural(e.received)
                or e.at > prefix.through or not e.at <= e.received <= prefix.received
                or prev is not None and (prev.at >= e.at or prev.after != e.before)):
            return Match("gap_or_conflict")
        seen.add(e.token)
        prev = e
        if e.mode == "branch_deletion" or e.after != launch.revision:
            continue
        if launch.token is not None and launch.token != e.token:
            continue
        if e.at == launch.at:
            tied = True
        if e.at < launch.at:
            eligible.append((i, e))
    if tied:
        return Match("tied")
    if not eligible:
        return Match("missing")
    if dispatches is not None:
        try:
            rows = _prior_edges(launch, prefix, dispatches, tick)
            if rows is not None:
                options = possible_last((*rows, frozenset(i for i, _ in eligible)))
                eligible = [(i, e) for i, e in eligible if i in options]
        except ValueError:
            return Match("dispatch_conflict")
        if not eligible:
            return Match("dispatch_conflict")
    if len(eligible) != 1:
        return Match("ambiguous")
    i, e = eligible[0]
    return Match("unique", e.mode, e.token, i + 1 < len(prefix.changes))


@dataclass(frozen=True)
class Basis:
    """Trusted extension of ONE existing exclusive task witness.

    The issuer must specify the exact occurrence, task (including run and
    attempt), and execution ref. It cannot grant a role by itself.
    """
    binding: tuple
    project: str
    ref: str
    token: str
    witness_id: str
    received: int
    workflow: str
    run: str
    attempt: int


@dataclass(frozen=True)
class Evidence:
    launch: Launch
    prefix: Prefix
    basis: Basis | None = None
    dispatches: Dispatches | None = None


def scope(key, evidence, tick, active):
    """A missing or mismatched basis withholds all exclusive role evidence."""
    from .task_replay import EXCLUSIVE
    exclusive = [w for w in active if w.kind in EXCLUSIVE]
    rest = [w for w in active if w.kind not in EXCLUSIVE]
    if type(evidence) is not Evidence:
        return rest, Match("no_launch"), False
    result = match(key, evidence.launch, evidence.prefix, tick, evidence.dispatches)
    basis = evidence.basis
    if (result.status != "unique" or type(basis) is not Basis or len(exclusive) != 1
            or not _key(basis.binding) or basis.binding != key
            or not all(map(_text, (basis.project, basis.ref, basis.token, basis.witness_id,
                                   basis.workflow, basis.run)))
            or type(basis.attempt) is not int or basis.attempt != evidence.launch.attempt
            or (basis.project, basis.ref, basis.workflow, basis.run) !=
               (evidence.launch.project, evidence.launch.ref,
                evidence.launch.workflow, evidence.launch.run)
            or basis.token != result.token or basis.witness_id != exclusive[0].evidence_id
            or not natural(basis.received)
            or not max(evidence.launch.received, exclusive[0].available_ns) <= basis.received < tick):
        return rest, result, False
    return active, result, True
