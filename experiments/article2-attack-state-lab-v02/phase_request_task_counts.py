"""Bounded passive histories for two jobs when the source of a fault can change.

Preconditions: one upstream-authenticated pair of distinct task revisions per
instance, one correct attribution per operation among two reports, trusted
ordered group closures and optional complete prefix totals on a common clock.
A count can only remove inconsistent pasts. It never labels an operation.
"""
from itertools import product
from typing import NamedTuple

from phase_request_task_intake import (History, METHOD, COUNT, DEPTH, GAP,
                                       UNKNOWN, valid_job, operation, status_ok, key)
from phase_request_task_sources import Observation, combine


class Prefix(NamedTuple):
    jobs: tuple
    through: int
    totals: tuple
    arrived: int


def rows(h, at):
    return () if h.updated < 0 or at - h.updated > GAP else h.rows


def append(state, lane, at, q, code):
    h = state[lane]
    value = 0 if code is None else 1 if 200 <= code < 300 else 2
    event = METHOD[q.method], value, COUNT * q.service + q.kind
    nxt = History((*rows(h, at), event)[-DEPTH:], at, h.revision + 1)
    return (state[0], nxt) if lane else (nxt, state[1])


class TaskCounts:
    """One serialized observer. Discard on session or task revision change."""
    def __init__(self, model, jobs, capacity=64):
        if (type(jobs) is not tuple or len(jobs) != 2 or not all(map(valid_job, jobs))
                or jobs[0].session != jobs[1].session or jobs[0].task == jobs[1].task
                or type(capacity) is not int or not 1 <= capacity <= 64):
            raise ValueError("two distinct task revisions and a valid capacity required")
        self.jobs, self.model, self.capacity = jobs, model, capacity
        self.states = {(History(), History())}
        self.seen = set()
        self.pending = ()
        self.tick = -1
        self.reason = ""
        self.pruned = 0

    def stop(self, reason):
        self.reason = self.reason or reason
        self.states.clear()
        return False

    def _accept(self, proof, at):
        # The caller omits late counters on this tick. Partial or stale
        # snapshots of earlier prefixes cannot constrain a longer history.
        if proof is None:
            return True
        if (type(proof) is not Prefix or type(proof.jobs) is not tuple
                or not all(map(valid_job, proof.jobs)) or proof.jobs != self.jobs
                or type(proof.through) is not int or proof.through != self.tick
                or type(proof.arrived) is not int or not self.tick <= proof.arrived < at
                or type(proof.totals) is not tuple or len(proof.totals) != 2
                or not all(type(v) is int and v >= 0 for v in proof.totals)
                or sum(proof.totals) != len(self.seen)):
            return self.stop("invalid_counter")
        allowed = {s for s in self.states if tuple(h.revision for h in s) == proof.totals}
        self.pruned += len(self.states) - len(allowed)
        self.states = allowed
        return bool(allowed) or self.stop("conflict")

    def _options(self, q):
        return tuple(sorted({self.jobs.index(j) for j in (q.claim, q.endpoint)
                             if j is not None}))

    def issue(self, at, group, proof=None):
        if type(group) is not tuple or not 1 <= len(group) <= 4096:
            self.stop("size")
            return ()
        if (self.reason or self.pending or type(at) is not int or at <= self.tick
                or any(type(q) is not Observation or not key(q.request)
                       or q.request in self.seen or not operation(q.method, q.service, q.kind)
                       or any(j is not None and (not valid_job(j) or j not in self.jobs)
                              for j in (q.claim, q.endpoint)) for q in group)
                or len({q.request for q in group}) != len(group)):
            self.stop("order_or_scope")
            return (UNKNOWN,) * len(group)
        if not self._accept(proof, at):
            return (UNKNOWN,) * len(group)
        self.tick, self.pending = at, group
        result = []
        for q in group:
            self.seen.add(q.request)
            lanes = self._options(q)
            if not lanes or q.claim is None or q.endpoint is None:
                result.append(UNKNOWN)
                continue
            mask = (0, 0)
            for s in self.states:
                for i in lanes:
                    h = s[i]
                    view = None if h.updated < 0 <= s[1-i].updated else rows(h, at)
                    mask = combine(mask, self.model.infer(view, q.method, q.service, q.kind))
            result.append(mask)
        return tuple(result)

    def close(self, group):
        """One (request, status, restored_job) in server order for every item.

        Only initially unresolved operations may supply a trusted late binding.
        A known pair of conflicting reports never sees an oracle resolution.
        """
        if (self.reason or not self.pending or type(group) is not tuple
                or len(group) != len(self.pending)):
            return self.stop("closure")
        for q, record in zip(self.pending, group, strict=True):
            if (type(record) is not tuple or len(record) != 3 or not key(record[0])
                    or record[0] != q.request or (record[1] is not None
                                                 and not status_ok(record[1]))):
                return self.stop("receipt")
            _, code, restored = record
            if q.claim is None or q.endpoint is None:
                if not valid_job(restored) or restored not in self.jobs:
                    return self.stop("unresolved")
                lanes = (self.jobs.index(restored),)
            elif restored is not None:
                return self.stop("unexpected_resolution")
            else:
                lanes = self._options(q)
            nxt = {append(s, i, self.tick, q, code) for s, i in product(self.states, lanes)}
            if len(nxt) > self.capacity:
                return self.stop("capacity")
            self.states = nxt
        self.pending = ()
        return True
