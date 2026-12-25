"""Passive two-stage observer for boundary assignments, with no backfill.

One instance per ordered delivery stream and namespace. At registration
only strictly earlier assignments can justify a decision. Evidence arriving
at the same timestamp may corroborate a *completed* call, exclusively for
future use. Independent completion delivery is an input contract.
"""
from collections import defaultdict
from time import perf_counter_ns

from phase_request_tasks import (
    ALL, LIMIT, Assignment, Tasks, Decision, Scope, Switches, PreparedObserver,
    matches, receive, valid,
)


class DeferredTasks(Tasks):
    """Like Tasks, but also accept a corroboration at finish for a missing proof.

    The proof in finish must carry exactly the registration tick. It never
    makes an earlier mask actionable. Any uncorroborated or contradictory
    binding permanently retires the affected version. Do not retain any
    decision past the observed invocation.
    """
    def __init__(self, model, extra, *, uncertainty_ns=0):
        super().__init__(model, extra, uncertainty_ns=uncertainty_ns)
        self._awaiting = {}
        self._hold = {}

    def begin(self, tick, calls, proofs):
        start = perf_counter_ns()
        calls = tuple(calls)
        proofs = tuple(proofs)
        if not (self.valid and self.pending is None and type(tick) is int and
                self.last < tick and 0 < len(calls) <= 4096 and all(map(valid, calls))):
            self.valid = False
            return (Decision(reason='invalid_group'),) * len(calls)
        ids = {c.query.request for c in calls}
        if (len(ids) != len(calls) or not ids.isdisjoint(self.seen) or
                any(type(x) is not Assignment or not valid(x.call)
                    or x.call.query.request not in ids for x in proofs)):
            self.valid = False
            return (Decision(reason='invalid_group'),) * len(calls)
        self.seen.update(ids)
        self.batch = ids
        self.last = tick
        lookup = defaultdict(list)
        for proof in proofs:
            lookup[proof.call.query.request].append(proof)
        versions = defaultdict(set)
        waiting = set()
        self._awaiting = {}
        for call in calls:
            s = call.scope
            versions[s[:2]].add(s.version)
            found = lookup[call.query.request]
            if not found:
                waiting.add(s)
                self._awaiting[call.query.request] = call
            elif len(found) != 1 or not matches(call, found[0], tick, self.margin):
                self._retire(s)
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
        for call in calls:
            s, q, service = call
            if s.version < self.latest[s[:2]] or s in self.retired:
                replies.append(Decision(reason='retired'))
                continue
            if s not in self.states:
                self.states[s] = Switches(PreparedObserver(*self.model))
            owner = self.states[s]
            # Reserve the actual invocation in registration order. A pending
            # assignment supplies no input. Its tentative output is discarded.
            mask = receive(owner, owner.version, tick, q, q, start, True,
                           owner.owner, q, start, True, service, service)
            if not owner.valid or q.request not in owner.pending:
                self._retire(s)
                replies.append(Decision(reason='invalid_history'))
                continue
            self.pending[q.request] = call
            if s in waiting or self._hold.get(s, -1) >= tick:
                replies.append(Decision(reason='pending'))
            else:
                replies.append(Decision(mask, True, 'verified'))
        if perf_counter_ns() - start >= LIMIT:
            return tuple(Decision(ALL, r.bound, 'expired') for r in replies)
        return tuple(Decision(reason='invalid_history') if r.bound and c.scope in self.retired
                     else r for c, r in zip(calls, replies))

    def finish(self, results, *, complete, corroborations=()):
        """Only evidence simultaneously recorded with intake may close a gap."""
        lookup = defaultdict(list)
        for proof in corroborations:
            if (type(proof) is not Assignment or not valid(proof.call)
                    or proof.call.query.request not in self.batch):
                self.valid = False
                return False
            lookup[proof.call.query.request].append(proof)
        for request, call in (self.pending or {}).items():
            if request not in self._awaiting:
                if request in lookup:
                    self._retire(call.scope)
                continue
            found = lookup[request]
            if not (len(found) == 1 and found[0].call == call and
                    type(found[0].received) is type(found[0].expires) is int and
                    found[0].received == self.last and found[0].expires > self.last + self.margin):
                self._retire(call.scope)
                continue
            self._hold[call.scope] = self.last + self.margin
        self._awaiting.clear()
        return super().finish(results, complete=complete)
