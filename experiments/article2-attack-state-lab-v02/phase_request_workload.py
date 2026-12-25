"""Passive evidence of polling. A continuing job is compatible with ordinary use.

One observer per trusted producer, ordered by registration groups. Resources
in Call retain the model's original granularity. Endpoint IDs here additionally
distinguish the full target, including query parameters. None of the IDs is
a class feature. The only operational estimate is Reading.mask: it never
removes an existing hypothesis. The other fields are for offline comparison.
"""
from collections import Counter
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, key
from phase_request_tasks import Call, Decision, Tasks, valid


class Endpoint(NamedTuple):
    origin: int
    address: int


class Intake(NamedTuple):
    call: Call
    target: Endpoint


class Observation(NamedTuple):
    query_id: str
    # True only for explicit non-final states from a trusted status response.
    continuing: bool
    monitor: Endpoint | None = None


class Reading(NamedTuple):
    original: Decision
    repeated: bool = False
    polling: bool = False
    linked: bool = False

    @property
    def mask(self):
        return self.original.mask | int(self.polling)


class _Previous(NamedTuple):
    service: int
    lineage: str
    origin: int
    last_get: int | None
    accepted: bool
    monitor: Endpoint | None


def endpoint(value):
    return type(value) is Endpoint and all(type(i) is int and i >= 0 for i in value)


def _related(prior, item):
    c, target = item
    return (prior is not None and prior.service == c.service
            and prior.lineage == c.query.before and prior.origin == target.origin)


class Workloads:
    """Transport must deliver the entire prior completion group before begin.

    Same-task concurrency discards evidence of serial continuation, even
    when both calls have the same resource. Other tasks keep their context.
    Unknown status or a lost observation ends a chain. A new accepted POST
    is required to infer polling again. Nothing is inferred from silence.
    """
    def __init__(self, model, extra, *, uncertainty_ns=0):
        self.base = Tasks(model, extra, uncertainty_ns=uncertainty_ns)
        self.previous = {}
        self.pending = None

    def _stop(self):
        self.previous.clear()
        self.pending = None
        self.base.valid = False
        return False

    def begin(self, tick, requests, proofs):
        start = perf_counter_ns()
        items = tuple(requests)
        if self.pending is not None or not all(type(x) is Intake and valid(x.call)
                                               and endpoint(x.target) for x in items):
            self._stop()
            return (Reading(Decision(reason='invalid_group')),) * len(items)
        replies = self.base.begin(tick, [x.call for x in items], proofs)
        if not self.base.valid:
            self._stop()
            return tuple(Reading(r) for r in replies)
        groups = Counter(x.call.scope for x in items)
        self.pending = {}
        out = []
        for x, r in zip(items, replies, strict=True):
            c, target = x
            s, q, _ = c
            owner = s[:2]
            last = self.previous.get(owner)
            if not r.bound or groups[s] != 1 or r.reason != 'verified':
                self.previous.pop(owner, None)
                out.append(Reading(r))
                continue
            prior = last[1] if last and last[0] == s.version and _related(last[1], x) else None
            repeat = (prior is not None and q.method == 'GET' and prior.last_get == target.address)
            poll = repeat and prior.accepted
            out.append(Reading(r, repeat, poll, poll and prior.monitor == target))
            self.pending[q.request] = (x, prior)
        if perf_counter_ns() - start >= LIMIT:
            self._stop()
            return tuple(Reading(Decision(ALL, r.bound, 'expired')) for r in replies)
        return tuple(out)

    def finish(self, results, observations, *, complete):
        pending, self.pending = self.pending, None
        records = tuple(results)
        if pending is None or not self.base.finish(records, complete=complete):
            return self._stop()
        facts = {}
        for note in observations:
            if not (type(note) is Observation and key(note.query_id)
                    and note.query_id in self.base.batch and note.query_id not in facts
                    and type(note.continuing) is bool
                    and (note.monitor is None or endpoint(note.monitor))):
                return self._stop()
            facts[note.query_id] = note
        for completion, _ in records:
            name = completion.query.request
            if name not in pending:
                continue
            item, prior = pending[name]
            c, target = item
            s, q, svc = c
            owner = s[:2]
            self.previous.pop(owner, None)
            if (not completion.observed or type(completion.status) is not int
                    or not 200 <= completion.status < 300):
                continue
            note = facts.get(name)
            if q.method == 'POST':
                accepted = completion.status == 202 and note is not None
                monitor = note.monitor if accepted and note else None
                if monitor and monitor.origin != target.origin:
                    monitor = None
                address = None
            else:
                accepted = bool(completion.status not in (204, 205)
                                and prior and prior.accepted and note and note.continuing
                                and prior.last_get in (None, target.address))
                monitor = prior.monitor if accepted else None
                address = target.address
            self.previous[owner] = (s.version, _Previous(svc, completion.after, target.origin,
                                                         address, accepted, monitor))
        return True
