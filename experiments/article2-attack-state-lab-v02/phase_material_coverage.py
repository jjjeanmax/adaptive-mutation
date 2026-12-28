"""Passive experiment with two clients awaiting one numerical workload.

The owner publishes required fragments. The consumer journals only completed
parts, never a disposition or a phase. A closed-world adapter attests table
completeness, identities, immutable versions and single-clock ordering. Truth
of the content is a separate assumption. Do not use a result as permission.
"""
from typing import NamedTuple

from phase_consumer_revision import Scope, _integer, _call, _scope
from phase_request_arrival import Call
from phase_request_history import key
from phase_request_two_lines import GAP, ALL
from phase_shared_read import (Attribution, Batch, LocalCopy, SharedReadEstimate,
                               _valid_wait)


class Parts(NamedTuple):
    scope: Scope
    call: Call
    slot: str
    source: str
    pieces: tuple
    complete: bool
    read: int
    received: int


class Observation(NamedTuple):
    scopes: tuple
    call: Call
    batch: Batch
    orders: tuple
    journal: tuple


class Prepared(NamedTuple):
    scopes: tuple
    call: Call
    first: int
    at: int
    value: Attribution


def _pieces(p, s, q, slot, source, start, at):
    if (type(p) is not Parts or not _scope(p.scope) or p.scope != s
            or not _call(p.call) or p.call != q or p.complete is not True
            or not key(p.slot) or p.slot != slot or type(p.source) is not str
            or p.source != source or not _integer(p.read) or not _integer(p.received)
            or not start <= p.read <= p.received < at
            or type(p.pieces) is not tuple or not 1 <= len(p.pieces) <= 64):
        return None
    values = {}
    for pair in p.pieces:
        if (type(pair) is not tuple or len(pair) != 2 or not key(pair[0])
                or not _integer(pair[1]) or pair[0] in values):
            return None
        values[pair[0]] = pair[1]
    return values


def needs(record, at):
    """Both needs or None for any invalid or incomplete observation."""
    if type(record) is not Observation or not _integer(at):
        return None
    scopes, q, batch, orders, journal = record
    if (not _call(q) or type(batch) is not Batch or type(batch.scheduled) is not bool
            or not _integer(batch.sealed) or not _integer(batch.received)
            or not batch.sealed <= batch.received < at
            or not all(type(seq) is tuple and len(seq) == 2 for seq in
                       (scopes, batch.requests, batch.copies, orders, journal))
            or not all(_scope(s) for s in scopes)):
        return None
    a, b = scopes
    if (a.task == b.task or a.attempt == b.attempt
            or a._replace(task=b.task, attempt=b.attempt) != b):
        return None
    found = []
    used = set()
    if not all(type(c) is LocalCopy and key(c.slot) for c in batch.copies):
        return None
    by_slot = {c.slot: c for c in batch.copies}
    for s, req, order, log in zip(scopes, batch.requests, orders, journal, strict=True):
        if not _valid_wait(s, q, req, batch.sealed):
            return None
        owner, assignment, waiting = req.record
        slot, issued = waiting.slot, assignment.issued
        left, right = owner.rows
        copy = by_slot.get(slot)
        if (owner != batch.requests[0].record.owner or left.slot == right.slot
                or left.receipt == right.receipt or slot in used or at-issued > GAP
                or not any(r.slot == slot and r.receipt == assignment.receipt
                           for r in owner.rows)
                or type(copy) is not LocalCopy or not _scope(copy.scope)
                or copy.scope != s or not key(copy.slot) or copy.slot != slot
                or not _integer(copy.observed) or not issued <= copy.observed <= batch.sealed
                or not _integer(copy.version) or copy.version > s.version):
            return None
        used.add(slot)
        wanted = _pieces(order, s, q, slot, 'order', issued, at)
        present = _pieces(log, s, q, slot, 'consumer', issued, at)
        if wanted is None or present is None:
            return None
        found.append(not wanted.items() <= present.items())
    return tuple(found)


def material_task(record, at):
    required = needs(record, at)
    if required is None or record.batch.scheduled or sum(required) != 1:
        return None
    return record.scopes[required.index(True)].task


def current(prepared, call, scopes, at):
    """Authenticated owner supplies current scopes at use, including generation."""
    if (type(prepared) is not Prepared or not _integer(at)
            or not _integer(prepared.first) or not _integer(prepared.at)
            or not prepared.first <= prepared.at < at <= prepared.first + GAP
            or not _call(call) or not _call(prepared.call) or prepared.call != call
            or type(scopes) is not tuple or len(scopes) != 2
            or type(prepared.scopes) is not tuple or prepared.scopes != scopes
            or not all(_scope(s) for s in (*scopes, *prepared.scopes))
            or type(prepared.value) is not Attribution
            or type(prepared.value.phases) is not int or not 0 < prepared.value.phases <= ALL
            or (prepared.value.task is not None and
                (not key(prepared.value.task) or prepared.value.task not in
                 (scopes[0].task, scopes[1].task)))):
        return Attribution(None, ALL)
    return prepared.value


class MaterialEstimate(SharedReadEstimate):
    """Issue a phase mask separately. This extra input never forces q0."""
    def prepare(self, at, q, receipts=(), *, record=None, **kwargs):
        mask = self.estimate(at, q, receipts, **kwargs).possible
        required = needs(record, at)
        if self.broken or not _call(q) or required is None or record.call != q:
            return None
        first = min(x.record.assignment.issued for x in record.batch.requests)
        task = None
        if not record.batch.scheduled and sum(required) == 1:
            task = record.scopes[required.index(True)].task
        return Prepared(record.scopes, q, first, at, Attribution(task, mask))
