"""Passive observation of joint processing under a versioned cell limit.

Trusted local adapters bind the rows of an immutable table edition to the
same order, a current request and the receiver. A snapshot is an observation,
never permission to act. A silently stale snapshot and a matching stale
notification cannot prove freshness. No attribution of intent by default.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, key
from phase_request_joint_view import estimate as grouping
from phase_request_tasks import Call, valid


class Binding(NamedTuple):
    call: Call
    edition: str
    worker: str
    receiver: str


class Prior(NamedTuple):
    binding: Binding
    rows: tuple
    received: int


class Limit(NamedTuple):
    binding: Binding
    revision: int
    cells: int
    received: int


class Snapshot(NamedTuple):
    nonce: str
    limit: Limit


class Result(NamedTuple):
    status: str = 'unknown'
    cells: int = 0
    phases: int = ALL
    reason: str = 'unverified'


def _bound(item):
    return (type(item) is Binding and valid(item.call)
            and all(key(s) for s in (item.edition, item.worker, item.receiver)))


def _grant(item, binding, start, at):
    return (type(item) is Limit and _bound(item.binding) and item.binding == binding
            and type(item.revision) is int and item.revision > 0
            and type(item.cells) is int and item.cells > 0
            and type(item.received) is int and start <= item.received < at)


def observe(binding, prior, catalog, fields, reply, *,
            start, requested, at, nonce, notice=None, classroom=False):
    """Report the projected number of occupied cells for one pair of views.

    All times in ns from one local clock. The caller supplies a unique
    challenge per check, the latest observed update, and stable bindings.
    A known update must not be superseded by an older snapshot. The base
    grouping contract gives the same workload names as experiment 225.
    """
    if (not _bound(binding) or not key(nonce)
            or any(type(t) is not int for t in (start, requested, at))
            or not 0 <= start <= requested < at < requested + LIMIT):
        return Result(reason='scope_or_time')
    if (type(prior) is not Prior or not _bound(prior.binding)
            or prior.binding != binding or type(prior.received) is not int
            or not start <= prior.received <= requested
            or type(prior.rows) is not tuple or not prior.rows
            or any(type(x) is not int for x in prior.rows)):
        return Result(reason='history')
    if (type(reply) is not Snapshot or not key(reply.nonce) or reply.nonce != nonce
            or not _grant(reply.limit, binding, requested, at)):
        return Result(reason='snapshot')
    current = reply.limit
    if notice is not None:
        if (not _grant(notice, binding, start, at)
                or current.revision < notice.revision
                or (current.revision == notice.revision and current.cells != notice.cells)):
            return Result(reason='disagreement')
    base = grouping(binding.call, catalog, fields, start=start, at=at, classroom=True)
    if (base.reason != 'classroom' or catalog.edition != binding.edition
            or len(fields[0].labels) != len(prior.rows)
            or any(x.received > requested for x in fields)):
        return Result(reason='inputs')
    cells = len(set(zip(prior.rows, fields[0].labels, fields[1].labels, strict=True)))
    excess = cells > current.cells
    status = 'over' if excess else 'within'
    # Even known operator error can produce exactly this observation. Only
    # a closed scenario assuming no such errors gives a singleton phase.
    phases = ALL
    if classroom is True and base.matches in (('index',), ('values',)):
        phases = (base.phases & ~1) if excess else 1
    return Result(status, cells, phases, 'joint')
