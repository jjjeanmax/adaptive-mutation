"""Passive attribution of one coalesced read. It never grants access.

The issuer and scheduler supply complete, immutable snapshots on one clock.
Only the two specified freshness requirements or an independent scheduled
refresh may cause a read. Both parties can use the result. A unique cause
does not identify the goal, the actor, or an incident.
"""
from typing import NamedTuple

from phase_consumer_revision import (Evidence, Owner, Reserve, Assignment, Waiting,
                                     Scope, _scope, _call, _integer)
from phase_consumer_dependency import Link, Snapshot
from phase_request_history import key
from phase_request_two_lines import GAP, ALL
from phase_resource_cause import CapacityEvidence


class Requirement(NamedTuple):
    record: Evidence
    minimum: int


class LocalCopy(NamedTuple):
    scope: Scope
    slot: str
    version: int
    observed: int


class Batch(NamedTuple):
    requests: tuple
    copies: tuple
    scheduled: bool
    sealed: int
    received: int


class Attribution(NamedTuple):
    task: str | None
    phases: int


def _valid_wait(s, call, item, at):
    if (type(item) is not Requirement or type(item.record) is not Evidence
            or not _integer(item.minimum) or item.minimum > s.version):
        return False
    o, a, w = item.record
    if not (type(o) is Owner and type(a) is Assignment and type(w) is Waiting
            and _scope(a.scope) and _scope(w.scope) and a.scope == w.scope == s
            and _call(a.call) and _call(w.call) and a.call == w.call == call
            and key(a.receipt) and key(w.slot) and type(w.observed) is Snapshot
            and type(w.observed.link) is Link and _integer(w.observed.link.version)
            and all(key(x) for x in (o.session, o.resource, o.recipient))
            and _integer(o.generation) and _integer(o.version)
            and (o.session, o.resource, o.version, o.recipient, o.generation)
            == (s.session, s.resource, s.version, s.recipient, s.generation)
            and o.complete is True and type(o.rows) is tuple and len(o.rows) == 2):
        return False
    t = w.observed
    if not (all(key(v) for v in (t.link.consumer,t.link.task,t.link.resource,t.link.future))
            and t.link == Link(s.recipient, s.task, s.resource, s.version, s.future)
            and t.complete is True and t.waiting is True and type(t.mismatch) is bool
            and all(_integer(v) for v in (a.issued, a.received, o.sampled, o.received,
                                         t.compared, t.sampled, t.received))
            and a.issued <= a.received <= at
            and a.issued <= o.sampled <= o.received <= at
            and a.issued <= t.compared <= t.sampled <= t.received <= at):
        return False
    return all(type(r) is Reserve and key(r.slot) and key(r.receipt)
               and r.occupied is True for r in o.rows)


def initiator(scopes, call, at, inputs):
    """Return a task only if its demand alone forces the current dispatch.

    Scope order is the order of the waiting consumers. Never compare a task
    identifier to a category. Unknown, redundant, and scheduled reads have
    no defensible single attribution.
    """
    if not (_call(call) and _integer(at) and type(scopes) is tuple and len(scopes)==2
            and all(_scope(s) for s in scopes) and type(inputs) is tuple
            and len(inputs)==1 and type(inputs[0]) is Batch):
        return None
    a, b = scopes
    if (a.task == b.task or a.attempt == b.attempt or a.future != b.future
            or a._replace(task=b.task, attempt=b.attempt) != b):
        return None
    requests, copies, scheduled, sealed, received = inputs[0]
    if (scheduled is not False or type(requests) is not tuple or len(requests)!=2
            or type(copies) is not tuple or len(copies)!=2
            or not _integer(sealed) or not _integer(received)
            or not sealed <= received < at):
        return None
    versions = {}
    for c in copies:
        if (type(c) is not LocalCopy or not _scope(c.scope)
                or not key(c.slot) or c.slot in versions or not _integer(c.observed)
                or not _integer(c.version) or c.version > a.version):
            return None
        versions[c.slot] = c
    candidates = []
    used = set()
    for s, req in zip(scopes, requests, strict=True):
        if not _valid_wait(s, call, req, sealed):
            return None
        owner, order, waiting = req.record
        if at-order.issued > GAP or owner != requests[0].record.owner:
            return None
        left, right = owner.rows
        if (left.slot == right.slot or left.receipt == right.receipt
                or waiting.slot not in versions or waiting.slot in used
                or not any(r.slot == waiting.slot and r.receipt == order.receipt
                           for r in owner.rows)):
            return None
        used.add(waiting.slot)
        copy = versions[waiting.slot]
        if copy.scope != s or not order.issued <= copy.observed <= sealed:
            return None
        if copy.version < req.minimum:
            candidates.append(s.task)
    return candidates[0] if len(candidates)==1 else None


class SharedReadEstimate(CapacityEvidence):
    def shared(self, at, call, receipts=(), *, scopes=(), inputs=(), **kwargs):
        mask = self.estimate(at, call, receipts, **kwargs).possible
        if self.broken:
            return Attribution(None, ALL)
        return Attribution(initiator(scopes, call, at, inputs), mask)
