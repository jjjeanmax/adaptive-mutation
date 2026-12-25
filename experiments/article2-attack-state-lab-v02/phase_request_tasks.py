"""Passive request inference for concurrent, separately assigned tasks.

One serialized caller per trusted origin. No task labels or outcomes in
begin(). The producer supplies the actual execution-time registration and
a separate earlier assignment, never an identity derived from a prediction.
A completed group must have been received before the next group is read.
"""
from collections import defaultdict
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_checked import receive
from phase_request_history import ALL, Query, Completion, key, query_ok, LIMIT
from phase_request_observer import Witness
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


class Scope(NamedTuple):
    session: str
    task: str
    version: int


class Call(NamedTuple):
    scope: Scope
    query: Query
    service: int


class Assignment(NamedTuple):
    call: Call
    received: int
    expires: int


class Decision(NamedTuple):
    mask: int = ALL
    bound: bool = False
    reason: str = 'no_binding'


def valid(c):
    return (type(c) is Call and type(c.scope) is Scope and key(c.scope.session)
            and key(c.scope.task) and type(c.scope.version) is int and c.scope.version > 0
            and query_ok(c.query) and type(c.service) is int and c.service >= 0)


def matches(call, proof, tick, margin):
    return (type(proof) is Assignment and valid(proof.call) and call == proof.call
            and type(proof.received) is type(proof.expires) is int
            and 0 <= proof.received < tick - margin and proof.expires > tick + margin)


class Tasks:
    """Assign one 143C state to each session, task and monotone version.

    The caller must pass *all* registrations for the tick together. A gap
    retires that version, not its neighbours. A known missing whole batch
    retires this observer. No reinterpretation of earlier answers.
    """
    def __init__(self, model, extra, *, uncertainty_ns=0):
        if type(uncertainty_ns) is not int or uncertainty_ns < 0:
            raise ValueError('bad clock bound')
        self.model = model, extra
        self.margin = 2 * uncertainty_ns
        self.last = -1
        self.seen = set()
        self.latest = {}
        self.states = {}
        self.retired = set()
        self.pending = None
        self.batch = set()
        self.valid = True

    def _retire(self, scope):
        self.states.pop(scope, None)
        self.retired.add(scope)

    def begin(self, tick, calls, proofs):
        """Return answers in registration order. Proofs are keyed by request."""
        start = perf_counter_ns()
        items = tuple(calls)
        denied = Decision(reason='invalid_group')
        if not (self.valid and self.pending is None and type(tick) is int and
                self.last < tick and 0 < len(items) <= 4096 and all(map(valid, items))):
            self.valid = False
            return (denied,) * len(items)
        ids = {x.query.request for x in items}
        if len(ids) != len(items) or not ids.isdisjoint(self.seen):
            self.valid = False
            return (denied,) * len(items)
        self.seen.update(ids)
        self.batch = ids
        self.last = tick
        lookup = defaultdict(list)
        for proof in proofs:
            if type(proof) is not Assignment or not valid(proof.call) or proof.call.query.request not in ids:
                self.valid = False
                return (denied,) * len(items)
            lookup[proof.call.query.request].append(proof)
        reasons = {}
        versions = defaultdict(set)
        for call in items:
            scope = call.scope
            versions[scope[:2]].add(scope.version)
            found = lookup[call.query.request]
            if len(found) != 1 or not matches(call, found[0], tick, self.margin):
                self._retire(scope)
                reasons[scope] = 'no_binding'
        for pair, new in versions.items():
            previous = self.latest.get(pair, 0)
            if len(new) > 1:
                for version in new:
                    self._retire(Scope(*pair, version))
            latest = max(previous, max(new))
            if previous and latest != previous:
                self._retire(Scope(*pair, previous))
            self.latest[pair] = latest
        self.pending = {}
        replies = []
        for call in items:
            s, q, service = call
            if s.version < self.latest[s[:2]] or s in self.retired:
                replies.append(Decision(reason=reasons.get(s, 'retired')))
                continue
            if s not in self.states:
                self.states[s] = Switches(PreparedObserver(*self.model))
            owner = self.states[s]
            proof = lookup[q.request][0]
            mask = receive(owner, owner.version, tick, proof.call.query, q, start, True,
                           owner.owner, q, start, True, proof.call.service, service)
            if not owner.valid or q.request not in owner.pending:
                self._retire(s)
                replies.append(Decision(reason='invalid_history'))
                continue
            self.pending[q.request] = call
            replies.append(Decision(mask, True, 'verified'))
        # No partial credit for an invalid history discovered later in the batch.
        if perf_counter_ns() - start >= LIMIT:
            return tuple(Decision(ALL, r.bound, 'expired') for r in replies)
        return tuple(Decision(reason='invalid_history') if r.bound and c.scope in self.retired
                     else r for c, r in zip(items, replies))

    def finish(self, results, *, complete):
        """Commit delivered completions only. Missing status != missing request.

        Each result is a (Completion, optional Witness) pair. Unknown status
        requires observed=False. A lost completion breaks its task history.
        """
        pending, self.pending = self.pending, None
        if not self.valid or pending is None or complete is not True:
            self.valid = False
            return False
        supplied = {}
        for record in results:
            if not (type(record) is tuple and len(record) == 2 and type(record[0]) is Completion
                    and query_ok(record[0].query) and
                    (record[1] is None or type(record[1]) is Witness)):
                self.valid = False
                return False
            query = record[0].query
            if query.request in supplied or query.request not in self.batch:
                self.valid = False
                return False
            supplied[query.request] = record
        grouped = defaultdict(list)
        for request, call in pending.items():
            entry = supplied.get(request)
            if (entry is None or entry[0].query != call.query or
                    (entry[1] is not None and
                     (not query_ok(entry[1].query) or entry[1].query != call.query or
                      type(entry[1].received) is not int or entry[1].received > self.last))):
                self._retire(call.scope)
            else:
                grouped[call.scope].append(entry)
        for s, group in grouped.items():
            if s not in self.retired and not self.states[s].finish(self.last, tuple(group), complete=True):
                self._retire(s)
        return all(c.scope not in self.retired for c in pending.values())
