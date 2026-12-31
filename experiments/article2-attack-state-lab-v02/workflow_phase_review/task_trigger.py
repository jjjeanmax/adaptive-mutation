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


def match(key, launch, prefix, tick):
    """Infer a unique earlier trigger, assuming a monitored branch push.

    No bound on queuing delay is assumed. The most recent arrival of the
    revision need not be the one that queued the job. Without an explicit
    occurrence id, even a complete prefix may leave multiple candidates.
    """
    if (not natural(tick) or not _key(key) or type(launch) is not Launch
            or not _key(launch.binding) or launch.binding != key
            or not all(map(_text, (launch.project, launch.ref, launch.revision)))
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


@dataclass(frozen=True)
class Evidence:
    launch: Launch
    prefix: Prefix
    basis: Basis | None = None


def scope(key, evidence, tick, active):
    """A missing or mismatched basis withholds all exclusive role evidence."""
    from .task_replay import EXCLUSIVE
    exclusive = [w for w in active if w.kind in EXCLUSIVE]
    rest = [w for w in active if w.kind not in EXCLUSIVE]
    if type(evidence) is not Evidence:
        return rest, Match("no_launch"), False
    result = match(key, evidence.launch, evidence.prefix, tick)
    basis = evidence.basis
    if (result.status != "unique" or type(basis) is not Basis or len(exclusive) != 1
            or not _key(basis.binding) or basis.binding != key
            or not all(map(_text, (basis.project, basis.ref, basis.token, basis.witness_id)))
            or (basis.project, basis.ref) != (evidence.launch.project, evidence.launch.ref)
            or basis.token != result.token or basis.witness_id != exclusive[0].evidence_id
            or not natural(basis.received)
            or not max(evidence.launch.received, exclusive[0].available_ns) <= basis.received < tick):
        return rest, result, False
    return active, result, True
