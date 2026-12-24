"""One causal cut across concurrent tasks on one registration clock.

Diagnostic only. A peer can invalidate a binding, never supply a missing grant.
No truth, incident labels, outcomes or previously issued decisions are read.
"""
import argparse
from collections import defaultdict
from heapq import merge
from itertools import groupby
import json
from pathlib import Path
import time

from .evaluate import binding, binding_fields, natural, require, roster_index
from .relation import PHASES
from .task_assignment import verified
from .task_lineage import DISPATCH, RUNTIME, ORDERS, ANCHORS, execution_instance
from .task_replay import TaskObservation, TaskPhaseObserver, observation_archive, read_observation
from .task_service import call_claims
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-shared-prefix/1'
EDGES = {DISPATCH, RUNTIME}
# Only independently observed execution can dispute a concrete invocation.
# Instructions, grants and reservations may describe a call that never ran.
OBSERVED_USE = {'receiver_destination', 'use_snapshot', 'service_command'}


class Invocations:
    """Positive evidence is irreversible, including partial and superseded cuts."""

    def __init__(self):
        self.owners = defaultdict(dict)
        self.ledgers = defaultdict(dict)
        self.instances = defaultdict(dict)
        self.roots = defaultdict(set)
        self.operations = defaultdict(dict)
        self.by_version = defaultdict(dict)
        self.by_token = defaultdict(dict)
        self.call_owners = defaultdict(dict)
        self.calls_by_owner = defaultdict(set)
        self.observed_instances = defaultdict(dict)

    def _call(self, call, owner, item):
        witnesses = self.call_owners[call]
        stamp = item.available_ns, item.evidence_id
        witnesses[owner] = min(witnesses.get(owner, stamp), stamp)
        self.calls_by_owner[owner].add(call)

    def shared_calls(self, key, registration):
        owner = key, registration['operation_id'], registration['operation_version']
        for call in self.calls_by_owner.get(owner, ()):
            witnesses = self.call_owners[call]
            if len(witnesses) > 1:
                yield from witnesses.values()

    def claim(self, key, token, item):
        claims = self.operations[key[:3], token]
        stamp = item.available_ns, item.evidence_id
        claims[key] = min(stamp, claims.get(key, stamp))

    def supplement(self, key, item):
        """A separately observed operation can contradict, never validate, the owner."""
        token = item.body['operation_id']
        version = item.body['operation_version']
        self.claim(key, token, item)
        stamp = item.available_ns, item.evidence_id
        if item.body['kind'] in OBSERVED_USE:
            owner = key, token, version
            self._call((key[:3], item.body['tx']), owner, item)
            for field in ('root', 'job', 'process'):
                if field in item.body:
                    scope = () if field == 'root' else key[:3]
                    claims = self.observed_instances[scope, field, item.body[field]]
                    claims[owner] = min(stamp, claims.get(owner, stamp))
        for index, value in ((self.by_version[key, version], token),
                             (self.by_token[key, token], version)):
            index[value] = min(stamp, index.get(value, stamp))

    def disputed(self, key, registration):
        token, version = registration['operation_id'], registration['operation_version']
        for claims, expected in ((self.by_version.get((key, version), {}), token),
                                 (self.by_token.get((key, token), {}), version)):
            for value, (_, ref) in claims.items():
                if value != expected:
                    yield ref

    def foreign_use(self, owner, edge):
        # There is exactly one enrolled source per edge role. Local instance
        # names are meaningful only within its host, session and epoch.
        field = 'job' if edge.kind == DISPATCH else 'process'
        for root, (instance, *_) in edge.frame.rows:
            for index in (((), 'root', root), (owner[0][:3], field, instance)):
                for other, (_, ref) in self.observed_instances.get(index, {}).items():
                    if other != owner:
                        yield ref

    def add(self, key, item):
        # Match the ownership scope of the delivery audit. A partial census
        # can prove presence even before the neighbour's own scheduled tick.
        tokens = [entry[0] for entry in item.census.items] if item.census else []
        if item.work_token:
            tokens.append(item.work_token)
        if item.registration:
            tokens.append(item.registration.token)
        for token in tokens:
            self.claim(key, token, item)
        for call, owner in call_claims(key, item):
            self._call(call, owner, item)
        if item.kind not in EDGES | {ORDERS, ANCHORS}:
            return
        ref = item.evidence_id
        for root, value in item.frame.rows:
            if item.kind not in EDGES:
                self.ledgers[root].setdefault((item.kind, value), ref)
                continue
            owner = key, item.work_token, item.execution_version
            self.owners[root].setdefault(owner, ref)
            # Instance IDs, not recyclable PIDs. Never compare across epochs.
            instance = execution_instance(key, item, value)
            self.instances[instance].setdefault(root, ref)
            self.roots[root].add(instance)

    def conflicts(self, root):
        for reason, claims in (('shared_execution_root', self.owners[root]),
                               ('contradictory_ledger', self.ledgers[root])):
            if len(claims) > 1:
                yield reason, claims.values()
        for instance in self.roots[root]:
            if len(self.instances[instance]) > 1:
                yield 'shared_execution_instance', self.instances[instance].values()


def ticks(key, grid):
    origin, period, count, _ = grid
    for i in range(1, count+1):
        yield origin+period*i, key


def schedule(grids):
    ordered = merge(*(ticks(key, grid) for key, grid in grids.items()))
    for tick, group in groupby(ordered, key=lambda x:x[0]):
        yield tick, [key for _,key in group]


def decision(key, tick, reason, phases=PHASES, *, expires=None, refs=(), conflicts=()):
    return dict(binding_fields(key), observer_profile=PROFILE, tick_ns=tick, issued_ns=None,
                valid_until_ns=expires, phases=list(phases), reason=reason,
                evidence_ids=sorted(refs), conflicts=sorted(conflicts),
                automatic_defender_action_authorized=False)


class Cohort:
    def __init__(self, keys, sources):
        keys = tuple(keys)
        require(len(set(keys)) == len(keys), 'duplicate task enrollment')
        self.observers = {k:TaskPhaseObserver(k, sources, measured_work=True) for k in keys}
        require(self.observers and len({k[4] for k in self.observers}) == 1,
                'one common registration clock required')
        require(all(o.services is not None and o.services.linked for o in self.observers.values()),
                'attribution channels required')
        self.ledger = Invocations()
        self.seen = set()
        self.counts = defaultdict(int)
        self.last = -1
        self.failure = None

    def _record(self, key, item, tick):
        require(key in self.observers and self.last <= item.available_ns < tick, 'invalid prefix')
        require(item.evidence_id not in self.seen, 'duplicate evidence ID')
        require(self.counts[key] < MAX_OBSERVATIONS, 'too many observations')
        self.counts[key] += 1
        self.seen.add(item.evidence_id)
        self.observers[key]._enqueue(item)
        self.ledger.add(key, item)

    def _row(self, key, tick):
        if self.failure:
            return decision(key, tick, self.failure)
        observer = self.observers[key]
        row = observer.decide(tick)
        result = self._finalize(key, tick, observer, row)
        # Preserve any existing refusal and its reason. A second token for the
        # same version (or vice versa) also vetoes an otherwise supported answer.
        if len(result['phases']) < len(PHASES) and verified(row):
            binding = row['operation_binding']
            disputed = set(self.ledger.disputed(key, binding))
            if disputed:
                return decision(key, tick, 'conflicting_invocation',
                                refs=disputed.union(result['evidence_ids']),
                                conflicts=['conflicting_operation_version'])
            result = self._check_execution(key, tick, result)
            if len(result['phases']) == len(PHASES):
                return result
            owner = key, binding['operation_id'], binding['operation_version']
            conflicts = {('shared_service_call', ref)
                         for _, ref in self.ledger.shared_calls(key, binding)}
            for kind in EDGES:
                edge = observer.services.latest.get(kind)
                if edge and (edge.work_token, edge.execution_version) == owner[1:]:
                    conflicts.update(('shared_execution_instance', ref)
                                     for ref in self.ledger.foreign_use(owner, edge))
            if conflicts:
                return decision(key, tick, 'conflicting_invocation',
                                refs=set(result['evidence_ids']) | {ref for _, ref in conflicts},
                                conflicts={reason for reason, _ in conflicts})
        return result

    def _check_execution(self, key, tick, result):
        """Allow profiles to retain more specific execution vetoes."""
        return result

    def _finalize(self, key, tick, observer, row):
        refs = set(row['evidence_ids'])
        # A service observation alone can rule out four phases before any
        # purpose is known. Such exclusions also require exclusive attribution.
        if len(row['phases']) < len(PHASES) and verified(row):
            conflicts = set()
            token = row['operation_binding']['operation_id']
            version = row['operation_binding']['operation_version']
            claims = self.ledger.operations.get((key[:3], token), {})
            if len(claims) > 1:
                conflicts.add('shared_operation_token')
                refs.update(ref for _, ref in claims.values())
            for edge in EDGES:
                event = observer.services.latest.get(edge)
                if event is None or (event.work_token, event.execution_version) != (token, version):
                    continue
                for root, _ in event.frame.rows:
                    for code, witnesses in self.ledger.conflicts(root):
                        # Disagreement about purpose alone does not disprove
                        # the observed mechanism. It only vetoes a decision
                        # which relied on an order or an incident link.
                        if code == 'contradictory_ledger' and row.get('lineage_status') not in ('ordered', 'linked'):
                            continue
                        conflicts.add(code)
                        refs.update(witnesses)
            if conflicts:
                return decision(key, tick, 'conflicting_invocation', refs=refs, conflicts=conflicts)
        return decision(key, tick, row['reason'], row['phases'], expires=row['valid_until_ns'], refs=refs)

    def cut(self, tick, due, parsed, error=None):
        """Install the whole prefix before issuing even the first decision."""
        require(natural(tick) and tick > self.last and due and len(set(due)) == len(due)
                and all(k in self.observers for k in due), 'invalid cohort tick')
        if not self.failure:
            try:
                # The archive index and live transport can order simultaneous
                # witnesses differently. Canonicalize ties only, preserving
                # validation of retroactive arrivals and the per-task limit.
                for _, group in groupby(parsed, key=lambda pair: pair[1].available_ns):
                    tied, pending = [], defaultdict(int)
                    for key, item in group:
                        require(key in self.observers, 'invalid prefix')
                        # Side records bypass the task observer. Check their
                        # own task identity before updating any shared ledger.
                        origin = (item.task_key if isinstance(item, TaskObservation)
                                  else binding(item.body, task_bound=True))
                        require(origin == key, 'record routed to another task')
                        pending[key] += 1
                        require(self.counts[key] + pending[key] <= MAX_OBSERVATIONS,
                                'too many observations')
                        tied.append((key, item))
                    for key, item in sorted(tied, key=lambda pair: pair[1].evidence_id):
                        self._record(key, item, tick)
                if error:
                    self.failure = 'registration_unavailable'
            except (ValueError, RecursionError, KeyError, TypeError):
                self.failure = 'invalid_registration'
        self.last = tick
        return [self._row(key, tick) for key in due]


def events(batch, sources):
    for arrived, line in batch:
        event = envelope(line, sources)
        body = event['body']
        key = binding(body, task_bound=True)
        require(natural(body.get('asof_ns')), 'invalid source cut')
        yield key, read_observation(key, sources, True, event['evidence_id'], event['source_id'],
                                    body, arrived, measured_work=True)


def stream(grids, cohort, registration, decode):
    clock = registration.clock
    require(all(key[4] == clock.domain for key in grids), 'clock does not match enrollment')
    for tick, due in schedule(grids):
        remaining = tick-clock.now_ns()
        while remaining > 0:
            time.sleep(min(remaining, 1_000_000_000)/1e9)
            remaining = tick-clock.now_ns()
        batch, error = registration.before(tick)
        for row in cohort.cut(tick, due, decode(batch), error):
            row['issued_ns'] = clock.now_ns()
            yield row


def live(roster, sources, registration):
    """Use a single task_stream.Registration for all enrolled sources."""
    grids = roster_index(roster, task_bound=True)
    yield from stream(grids, Cohort(grids, sources), registration, lambda batch: events(batch, sources))


def replay(folder, manifest_sha):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    cohort = Cohort(grids, sources)
    records = sorted(((k,item) for k,items in stored.items() for item in items),
                     key=lambda pair:pair[1].available_ns)
    pos = 0
    for tick, due in schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from cohort.cut(tick, due, records[start:pos])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    for row in replay(args.archive, args.manifest_sha256):
        print(json.dumps(row, sort_keys=True, allow_nan=False))
