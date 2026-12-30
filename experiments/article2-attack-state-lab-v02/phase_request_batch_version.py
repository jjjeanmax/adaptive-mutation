"""Associate earlier client batches and audit events for one scoped task.

Caller supplies the authenticated session, operation, worker and service
namespace, already partitioned. A client signature is the normalized request,
not a timestamp or a class. A token must resolve to one response of the same
operation in its batch. An earlier version is only a hypothesis. Never infer
authorization, continued validity, intent, or a phase from this module.
"""
from collections import defaultdict
from math import isfinite
from typing import NamedTuple


class Receipt(NamedTuple):
    batch: int
    signature: str
    valid_token: bool
    complete: bool
    versions: frozenset
    relevant: bool = True


class Audit(NamedTuple):
    signature: str
    wall: float
    tick: int
    success: bool
    relevant: bool = True


class Suggestion(NamedTuple):
    reason: str
    version: str | None = None


def _time(wall, tick):
    return (type(wall) in (float, int) and (type(wall) is int or isfinite(wall))
            and type(tick) is int)


def _key(k):
    return type(k) is str and bool(k)


def suggest(receipts, events, stop, wall, tick, *, scoped=False):
    """Match the closed prefix before a read. No tie-breaking inside a batch.

    scoped=True discards requests proven disjoint on each channel. Missing
    receipts or unmatched audit entries on the retained scope force abstention.
    No truncation of the current open batch into an apparently closed prefix.
    """
    if type(stop) is not int or stop < 0 or not _time(wall, tick) or type(scoped) is not bool:
        return Suggestion('invalid')
    past = {}
    for e in events:
        if type(e) is not Audit or not _time(e.wall, e.tick):
            return Suggestion('invalid')
        if e.wall >= wall:
            continue
        if type(e.relevant) is not bool:
            return Suggestion('invalid')
        if scoped and not e.relevant:
            continue
        if not _key(e.signature) or e.signature in past:
            return Suggestion('unlinked')
        past[e.signature] = e
    groups = defaultdict(list)
    versions = set()
    errors = set()
    for r in receipts:
        if type(r) is not Receipt or type(r.batch) is not int or r.batch < 0:
            return Suggestion('invalid')
        if r.batch >= stop:
            continue
        if type(r.relevant) is not bool:
            return Suggestion('invalid')
        if scoped and not r.relevant:
            continue
        if not _key(r.signature) or r.valid_token is not True:
            errors.add('unlinked')
            continue
        e = past.pop(r.signature, None)
        if e is None or r.relevant != e.relevant:
            errors.add('unlinked')
            continue
        if e.tick >= tick:
            errors.add('clock')
        groups[r.batch].append(e)
        if r.relevant:
            if e.success is not True:
                errors.add('failed')
            if r.complete is not True:
                errors.add('incomplete')
            elif type(r.versions) is not frozenset or not all(map(_key,r.versions)):
                errors.add('invalid')
            else:
                versions.update(r.versions)
    if past:
        errors.add('unlinked')
    boundary = None
    for _,rows in sorted(groups.items()):
        if boundary and any(e.wall <= boundary[0] or e.tick <= boundary[1] for e in rows):
            errors.add('clock')
        boundary = max(e.wall for e in rows),max(e.tick for e in rows)
    for reason in ('unlinked','clock','failed','incomplete','invalid'):
        if reason in errors:
            return Suggestion(reason)
    if not groups:
        return Suggestion('absent')
    if not versions:
        return Suggestion('no_match')
    if len(versions)>1:
        return Suggestion('conflict')
    return Suggestion('unique',versions.pop())
