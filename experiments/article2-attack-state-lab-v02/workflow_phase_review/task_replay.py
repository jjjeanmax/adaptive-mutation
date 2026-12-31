"""Replay a pinned, observation-only archive into retrospective task-scoped phase rows."""
import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
import json
from pathlib import Path
from unicodedata import normalize

from .evaluate import (anchored, binding, binding_fields, load_task_observation, names, natural, parse,
                       pinned, require, roster_index)
from workflow_queue_lineage.method import TARGET_DEPTH
from .relation import ABSENT, ACTIVE, CODES, KINDS, PHASE_REQUIREMENTS, PHASES, UNKNOWN, interpret
from .task_assignment import (EXECUTION, OPERATION, OperationRegister, Registration,
                              SerialExecution, digest, execution_issuer, issuer)
from .task_mandate import CHECK, REVIEW, REVOCABLE as MANDATE_TYPES, Mandates, Scope, mandate_issuer
from .task_service import RESOURCE, SERVICE, Frame, ServiceFrames, validate_registry
from .task_secondary import SECONDARY_INPUTS
from . import task_lineage as lineage
from . import usage_stream as usage


LEGACY_INPUT = 'Lab02-task-observer-input/1'
INVENTORY_INPUT = 'Lab02-task-observer-input/2'
WORK_INPUT = 'Lab02-task-observer-input/3'
QUEUE = 'task_queue_snapshot'
NATIVE = 'task_active_operation_snapshot'
WORK_SOURCES = {QUEUE, NATIVE}
RESOURCE_CODES = {'directory': 'A', 'file': 'B'}
BOUND_MECHANISMS = frozenset(kind for kind, code in PHASE_REQUIREMENTS.values() if code is not None)
INVENTORY = 'mechanism_inventory_complete'
PROVENANCE = 'task_provenance_recorded'
COMPLETION = 'task_completion_recorded'
EXCLUSIVE = frozenset(('benign_exclusive_task', 'incident_exclusive_task'))
MECHANISMS = frozenset(kind for kind, _ in PHASE_REQUIREMENTS.values())


def native_type(value):
    return (isinstance(value, str) and bool(value.strip()) and value.strip().casefold() not in PHASES
            and value not in KINDS)


def source_alias(value):
    """Compare role identities only. Signed or pinned source names stay exact."""
    return normalize('NFKC', value).strip().casefold()


def distinct_sources(sources):
    aliases = {source_alias(name) for name in sources}
    return '' not in aliases and len(aliases) == len(sources)


def validate_sources(sources, *, version_two=True, measured_work=False):
    allowed = KINDS | {PROVENANCE, COMPLETION} if version_two else KINDS
    if measured_work:
        require(version_two, 'measured work requires a named inventory')
        allowed = (allowed | WORK_SOURCES | {OPERATION, EXECUTION, RESOURCE}
                   | MANDATE_TYPES | SERVICE | usage.TYPES | SECONDARY_INPUTS | lineage.CHANNELS)
    require(isinstance(sources, dict) and names(list(sources)), 'invalid source registry')
    if measured_work:
        require(distinct_sources(sources), 'overlapping task source aliases')
    for policy in sources.values():
        require(isinstance(policy, dict) and names(policy.get('kinds')) and set(policy['kinds']) <= allowed,
                'invalid source kinds')
        expected = {'kinds', 'max_age_ns'}
        if 'without_purpose' in policy:
            require(measured_work and policy['kinds']==[OPERATION] and policy['without_purpose'] is True,
                    'only the service operation owner may declare no purpose source')
            expected.add('without_purpose')
        if REVIEW in policy['kinds']:
            for flag in ('renew_each_tick', 'report_withdrawal'):
                if flag in policy:
                    require(policy[flag] is True, 'invalid mandate policy')
                    expected.add(flag)
        if NATIVE in policy['kinds']:
            expected.add('operation_code_map')
            if 'corroborates_queue' in policy:
                expected.add('corroborates_queue')
                queue = policy['corroborates_queue']
                require(isinstance(queue, str) and isinstance(sources.get(queue), dict)
                        and sources[queue].get('kinds') == [QUEUE], 'no registered queue to corroborate')
            mapping = policy.get('operation_code_map')
            require(isinstance(mapping, dict) and bool(mapping) and
                    all(native_type(k) and v in CODES for k, v in mapping.items()),
                    'native operation types must map to registered work codes')
        require(set(policy) == expected
                and natural(policy['max_age_ns']) and policy['max_age_ns'] > 0,
                'invalid source kinds or maximum age')
    if measured_work:
        if any(usage.TYPES.intersection(p['kinds']) for p in sources.values()):
            usage.validate(sources, QUEUE)
        else:
            validate_registry(sources, QUEUE)
        issuer(sources)
        execution_issuer(sources)
        mandate_issuer(sources)
        issuers = [p for p in sources.values() if WORK_SOURCES.intersection(p['kinds'])]
        paired = len(issuers) == 2 and any('corroborates_queue' in p for p in issuers)
        require((len(issuers) <= 1 or paired) and all(len(p['kinds']) == 1 for p in issuers),
                'task work requires an isolated issuer or an explicitly paired registry')


@dataclass(frozen=True)
class QueueCensus:
    complete: bool
    items: tuple

    @classmethod
    def parse(cls, body):
        complete, items = body.get('complete'), body.get('items')
        require(type(complete) is bool and isinstance(items, list), 'expected completeness and queue items')
        rows = {}
        for item in items:
            require(isinstance(item, dict) and set(item) ==
                    {'operation_id', 'resource_kind', 'admitted_units', 'remaining_units'}, 'invalid queue item')
            token, resource = item['operation_id'], item['resource_kind']
            initial, remaining = item['admitted_units'], item['remaining_units']
            require(isinstance(token, str) and token.strip() and token not in rows and
                    isinstance(resource, str) and resource in RESOURCE_CODES and natural(remaining)
                    and remaining > 0 and (initial is None or natural(initial) and initial >= remaining),
                    'invalid operation identity, resource or queue depth')
            rows[token] = (RESOURCE_CODES[resource], initial, remaining)
        return cls(complete, tuple((token, *rows[token]) for token in sorted(rows)))


@dataclass(frozen=True)
class NativeCensus:
    complete: bool
    items: tuple

    @classmethod
    def parse(cls, body, mapping):
        complete, items = body.get('complete'), body.get('items')
        require(type(complete) is bool and isinstance(items, list), 'expected completeness and active operations')
        rows = {}
        for item in items:
            require(isinstance(item, dict) and set(item) == {'operation_id', 'operation_type'},
                    'expected one native operation identifier and source type')
            token, op_type = item['operation_id'], item['operation_type']
            require(isinstance(token, str) and token.strip() and token not in rows and native_type(op_type),
                    'invalid native operation')
            rows[token] = (op_type, mapping.get(op_type))
        return cls(complete, tuple((token, *rows[token]) for token in sorted(rows)))


@dataclass(frozen=True)
class TaskObservation:
    binding: tuple
    kind: str
    start_ns: int
    end_ns: int
    available_ns: int
    evidence_id: str
    source_id: str
    member_ids: frozenset | None
    task_id: str
    work_token: str | None = None
    census: QueueCensus | NativeCensus | None = None
    registration: Registration | None = None
    fingerprint: str | None = None
    execution_version: int | None = None
    scope: Scope | None = None
    revoked: bool | None = None
    frame: Frame | usage.Fields | None = None

    @property
    def task_key(self):
        # The relation uses the five-field resource binding. Routing also
        # needs the task, even after the original envelope has been parsed.
        return (*self.binding, self.task_id)


def read_observation(key, sources, version_two, ref, source, body, received_ns, *, measured_work=False):
    require(isinstance(ref, str) and ref.strip(), 'nonempty evidence ID required')
    require(isinstance(body, dict) and isinstance(body.get('kind'), str), 'invalid observation kind')
    fields = {'kind', 'source_id', 'binding', 'task_id', 'asof_ns'}
    kind = body['kind']
    require(isinstance(source, str) and source in sources and body.get('source_id') == source and
            binding(body, task_bound=True) == key and kind in sources[source]['kinds'],
            'unregistered issuer, kind or foreign binding')
    members = None
    token = census = registration = None
    version = None
    scope = None
    frame = None
    if measured_work and kind in usage.TYPES:
        fields.update(('operation_id','operation_version','transaction','part','fields'))
        token, version = body.get('operation_id'), body.get('operation_version')
        require(body.keys()==fields and names([token]) and natural(version) and version>0,
                'expected bound field evidence without labels')
        frame = usage.Fields.parse(body)
    if measured_work and kind in SERVICE | {RESOURCE} | SECONDARY_INPUTS | lineage.CHANNELS:
        fields.update(('operation_id', 'operation_version', 'complete', 'items'))
        frame = Frame.parse(body)
        token, version = body['operation_id'], body['operation_version']
    if measured_work and kind in MANDATE_TYPES:
        fields.update(('operation_version', 'ticket', 'resource_kind'))
        scope = Scope.parse(body)
        if kind in (CHECK, REVIEW):
            fields.add('operation_id')
            token = body['operation_id']
        if kind == REVIEW:
            fields.add('revoked')
            require(type(body.get('revoked')) is bool, 'expected explicit grant review')
    if measured_work and kind == EXECUTION:
        fields.update(('operation_id', 'operation_version'))
        token, version = body.get('operation_id'), body.get('operation_version')
        require(names([token]) and natural(version) and version > 0, 'bad current execution')
    if version_two and kind == INVENTORY:
        fields.add('member_ids')
        ids = body.get('member_ids')
        require(names(ids) and ids, 'inventory requires nonempty unique mechanism evidence IDs')
        members = frozenset(ids)
    if measured_work and kind in BOUND_MECHANISMS:
        fields.add('operation_id')
        token = body.get('operation_id')
        require(isinstance(token, str) and token.strip(), 'nonempty bound operation_id required')
    elif measured_work and kind == QUEUE:
        fields.update(('complete', 'items'))
        census = QueueCensus.parse(body)
    elif measured_work and kind == NATIVE:
        fields.update(('complete', 'items'))
        census = NativeCensus.parse(body, sources[source]['operation_code_map'])
    elif measured_work and kind == OPERATION:
        fields.update(('operation_id', 'operation_version', 'context_sha256'))
        registration = Registration.parse(body)
    require(set(body) == fields, 'expected atomic operational assertion without reference labels or future end')
    asof = body['asof_ns']
    require(natural(received_ns) and natural(asof) and asof <= received_ns, 'invalid as-of or receipt time')
    fingerprint = digest([ref, body]) if measured_work and kind in KINDS and issuer(sources) else None
    return TaskObservation(key[:5], kind, asof, asof + sources[source]['max_age_ns'],
                           received_ns, ref, source, members, key[5], token, census, registration, fingerprint, version, scope,
                           body.get('revoked'), frame)


class TaskInventories:
    """Track only received records for one enrolled task in one clock domain."""

    def __init__(self):
        self.latest_by_issuer = {}
        self.latest_context = {}
        self.latest_lists = {}
        self.latest_mechanism_time = -1
        self.latest_mechanism_ids = set()

    def receive(self, witness):
        if witness.kind in EXCLUSIVE:
            stamp = (witness.start_ns, witness.evidence_id)
            self.latest_context[witness.kind] = max(stamp, self.latest_context.get(witness.kind, stamp))
        elif witness.kind == INVENTORY:
            issuer = witness.source_id
            self.latest_by_issuer[issuer] = max(self.latest_by_issuer.get(issuer, -1), witness.start_ns)
            # Keep the two newest distinct lists in source time. For any live
            # list one of these is the latest disagreement, if one exists.
            stamp = (witness.start_ns, witness.evidence_id)
            members = witness.member_ids
            self.latest_lists[members] = max(stamp, self.latest_lists.get(members, stamp))
            if len(self.latest_lists) > 2:
                del self.latest_lists[min(self.latest_lists, key=self.latest_lists.get)]
        elif witness.kind in MECHANISMS:
            if witness.start_ns > self.latest_mechanism_time:
                self.latest_mechanism_time = witness.start_ns
                self.latest_mechanism_ids.clear()
            if witness.start_ns == self.latest_mechanism_time:
                self.latest_mechanism_ids.add(witness.evidence_id)

    def resolve(self, active):
        """Suppress incomplete inventories before evaluating the phase relation."""
        observations = [w for w in active if w.kind != INVENTORY]
        # A longer retention time cannot restore an older, contradicted claim.
        # Keep the newer reference as a blocker, never as positive evidence.
        contexts = {w.kind for w in observations if w.kind in EXCLUSIVE}
        if len(contexts) == 1 and len(self.latest_context) == 2:
            other, = EXCLUSIVE - contexts
            stamp, ref = self.latest_context[other]
            if stamp >= max(w.start_ns for w in observations if w.kind in contexts):
                return ([w for w in observations if w.kind not in EXCLUSIVE],
                        'superseded_task_context', [ref, *(w.evidence_id for w in observations if w.kind in contexts)])
        current = [w for w in active if w.kind == INVENTORY and
                   w.start_ns == self.latest_by_issuer[w.source_id]]
        if not current:
            return observations, None, []
        lists = {w.member_ids for w in current}
        reason = None
        if len(lists) != 1:
            reason = 'conflicting_mechanism_inventories'
        else:
            members = next(iter(lists))
            # A short-lived reconfirmation can defeat a prior contradiction
            # only while still available. Expired records may block, never clear.
            latest_live = max(w.start_ns for w in current)
            if ('incident_exclusive_task' in contexts and 'benign_exclusive_task' in self.latest_context
                    and latest_live <= self.latest_context['benign_exclusive_task'][0]):
                return (observations, 'superseded_mechanism_inventory',
                        [self.latest_context['benign_exclusive_task'][1], *(w.evidence_id for w in current)])
            blockers = [ref for other, (stamp, ref) in self.latest_lists.items()
                        if members != other and stamp >= latest_live]
            if blockers:
                return (observations, 'superseded_mechanism_inventory',
                        [*blockers, *(w.evidence_id for w in current)])
            seen = {w.evidence_id for w in observations if w.kind in MECHANISMS}
            asof = min(w.start_ns for w in current)
            if not members <= seen:
                reason = 'mechanism_inventory_member_unavailable'
            elif (members != seen or self.latest_mechanism_time > asof or
                  (self.latest_mechanism_time == asof and not self.latest_mechanism_ids <= members)):
                reason = 'mechanism_inventory_out_of_sync'
        if reason:
            return observations, reason, [w.evidence_id for w in current]
        return observations + current, None, []


@dataclass(frozen=True)
class OperationHistory:
    identity: str
    initial: int | None
    remaining: int | None
    evidence_id: str
    initial_evidence_id: str | None
    largest_remaining: int | None
    largest_evidence_id: str


class TaskWorkSnapshots:
    """Track complete snapshots from the separately registered work observer for this task."""

    def __init__(self):
        self.asof = -1
        self.census = None
        self.end = 0
        self.ids = set()
        self.history = {}
        self.conflict_ids = set()
        self.previous = {}
        self.retired = {}

    def receive(self, observation):
        stamp = observation.start_ns
        census = observation.census
        ref = observation.evidence_id
        if stamp == self.asof:
            self.ids.add(ref)
        prior = self.history.get(stamp)
        if prior is not None:
            if prior[0] != census and not self.conflict_ids:
                self.conflict_ids.update((prior[1], ref))
            return
        self.history[stamp] = (census, ref)
        if stamp > self.asof:
            self.asof = stamp
            self.census = census
            self.end = observation.end_ns
            self.ids = {ref}
            if not self.conflict_ids:
                self._advance(census, ref)
        elif not self.conflict_ids and (census.complete or census.items):
            # Late evidence may establish a gap or changed token identity. Recheck
            # lineage in source time without replacing the freshest measurement.
            self.previous.clear()
            self.retired.clear()
            for source_time in sorted(self.history):
                self._advance(*self.history[source_time])
                if self.conflict_ids:
                    break

    def _advance(self, census, ref):
        # A partial report can contradict a positive observation, but an omitted
        # token is evidence of retirement only in a complete census.
        current = {} if census.complete else self.previous.copy()
        if census.complete:
            tokens = {entry[0] for entry in census.items}
            for token in self.previous.keys() - tokens:
                self.retired[token] = (self.previous[token].evidence_id, ref)
        for entry in census.items:
            if isinstance(census, NativeCensus):
                token, identity, _ = entry
                initial = remaining = None
            else:
                token, identity, initial, remaining = entry
            if token in self.retired:
                self.conflict_ids.update((*self.retired[token], ref))
                return
            initial_ref = ref if initial is not None else None
            prior = self.previous.get(token)
            largest, largest_ref = remaining, ref
            if prior is not None:
                if identity != prior.identity or (remaining is not None and remaining > prior.remaining):
                    self.conflict_ids.update((prior.evidence_id, ref))
                    return
                # The residual cannot increase, so the first positive sighting
                # bounds any later disclosure of the original admission size.
                largest, largest_ref = prior.largest_remaining, prior.largest_evidence_id
                if prior.initial is not None:
                    if initial is not None and initial != prior.initial:
                        self.conflict_ids.update((prior.initial_evidence_id, ref))
                        return
                    initial, initial_ref = prior.initial, prior.initial_evidence_id
                elif initial is not None and initial < largest:
                    self.conflict_ids.update((largest_ref, ref))
                    return
            current[token] = OperationHistory(identity, initial, remaining, ref, initial_ref, largest, largest_ref)
        self.previous = current

    def snapshot(self, tick):
        active = {code: set() for code in CODES}
        if self.census is None:
            status = 'not_received'
        elif self.conflict_ids:
            status = 'conflicting_census'
        elif tick >= self.end:
            status = 'expired_census'
        elif not self.census.complete:
            status = 'incomplete_census'
        else:
            work = dict.fromkeys(CODES, ABSENT)
            if isinstance(self.census, NativeCensus):
                if any(code is None for _, _, code in self.census.items):
                    work = dict.fromkeys(CODES, UNKNOWN)
                for token, _, code in self.census.items:
                    if code is not None:
                        active[code].add(token)
                        work[code] = ACTIVE
                return work, active, self.asof, 'complete_census'
            for token, code, initial, remaining in self.census.items:
                if initial == TARGET_DEPTH:
                    work[code] = ACTIVE
                    active[code].add(token)
                elif initial is None and remaining <= TARGET_DEPTH and work[code] != ACTIVE:
                    work[code] = UNKNOWN
            return work, active, self.asof, 'complete_census'
        return dict.fromkeys(CODES, UNKNOWN), active, None, status


class PairedWorkSnapshots:
    """Two registered views of the same active operations on one clock."""

    def __init__(self):
        self.views = {QUEUE: TaskWorkSnapshots(), NATIVE: TaskWorkSnapshots()}
        self.end = 0
        self.conflict_ids = set()
        self.identities = {}
        self.observed = {}
        self.complete = {}
        self.disqualified = {}
        self.native_targets = {}
        self.mode = None

    @property
    def ids(self):
        return set().union(*(v.ids | v.conflict_ids for v in self.views.values()))

    def receive(self, observation):
        view = self.views[observation.kind]
        view.receive(observation)
        t, ref = observation.start_ns, observation.evidence_id
        present = {row[0] for row in observation.census.items}
        if observation.census.complete:
            if t in self.complete and self.complete[t][0] != present:
                # The two lists purport to cover precisely the same instant.
                # Detect the omission before one can overwrite the other.
                self.conflict_ids.update((self.complete[t][1], ref))
            self.complete[t] = present, ref
            for token, (first, last) in self.observed.items():
                if token not in present and first[0] <= t <= last[0]:
                    self.conflict_ids.update((first[1], ref, last[1]))
        # A token cannot change resource type, even when the contradictory
        # record arrives late or is no longer the latest snapshot on its path.
        for item in observation.census.items:
            token = item[0]
            stamp = (t, observation.evidence_id)
            first, last = self.observed.get(token, (stamp, stamp))
            if t <= first[0] or t >= last[0]:
                for when, (tokens, absent_id) in self.complete.items():
                    if min(first[0], t) <= when <= max(last[0], t) and token not in tokens:
                        self.conflict_ids.update((first[1], last[1], absent_id, stamp[1]))
            self.observed[token] = min(first, stamp), max(last, stamp)
            if observation.kind == QUEUE and ((item[2] is not None and item[2] != TARGET_DEPTH)
                                              or item[3] > TARGET_DEPTH):
                self.disqualified[token] = observation.evidence_id
            code = item[1] if observation.kind == QUEUE else item[2]
            if code is None:
                continue
            old, original = self.identities.setdefault(token, (code, observation.evidence_id))
            if code != old:
                self.conflict_ids.update((original, observation.evidence_id))
            if observation.kind == NATIVE:
                self.native_targets[token] = observation.evidence_id
            if token in self.native_targets and token in self.disqualified:
                self.conflict_ids.update((self.native_targets[token], self.disqualified[token]))

    def snapshot(self, tick):
        def blocked(reason):
            self.mode = 'unresolved'
            return dict.fromkeys(CODES, UNKNOWN), {c: set() for c in CODES}, None, reason

        snapshots = {k: v.snapshot(tick) for k, v in self.views.items()}
        if self.conflict_ids or any(v.conflict_ids for v in self.views.values()):
            return blocked('conflicting_census')
        fresh = [k for k, s in snapshots.items() if s[2] is not None]
        if not fresh:
            latest = max(self.views, key=lambda k: self.views[k].asof)
            return blocked(snapshots[latest][3])
        selected = min(fresh, key=lambda k: self.views[k].asof)
        work, tokens, asof, status = snapshots[selected]
        if len(fresh) == 2:
            # Use the earlier instant to check that BOTH observations postdate
            # the mechanism. Disagreement or uncertain type cannot add support.
            a, b = snapshots[QUEUE], snapshots[NATIVE]
            if a[:2] != b[:2]:
                return blocked('work_views_disagree')
            self.mode = 'joint'
        else:
            other = self.views[NATIVE if selected == QUEUE else QUEUE]
            if other.asof >= asof:
                return blocked('newer_view_unverified')
            self.mode = 'queue_only' if selected == QUEUE else 'registry_only'
        self.end = min(self.views[k].end for k in fresh)
        return work, tokens, asof, status


class TaskPhaseObserver:
    """Causal estimator shared by archive replay and locally timed observation intake."""

    def __init__(self, key, sources, *, version_two=True, measured_work=False, pickup_policy=None,
                 route_policy=None, effect_policy=None, selection_policy=None, require_trigger=False):
        require(isinstance(key, (tuple, list)) and len(key) == 6 and
                all(isinstance(s, str) and s.strip() for s in key), 'expected six task binding fields')
        validate_sources(sources, version_two=version_two, measured_work=measured_work)
        self.key = tuple(key)
        self.sources = {name: {'kinds': frozenset(p['kinds']), 'max_age_ns': p['max_age_ns'],
                               'operation_code_map': dict(p.get('operation_code_map', {}))}
                        for name, p in sources.items()}
        self.version_two = version_two
        self.queue = TaskWorkSnapshots() if measured_work else None
        if measured_work and any('corroborates_queue' in s for s in sources.values()):
            self.queue = PairedWorkSnapshots()
        self.inventories = TaskInventories() if version_two else None
        owner = issuer(sources) if measured_work else None
        self.register = (OperationRegister(self.key, unclassified=sources[owner].get('without_purpose',False))
                         if owner else None)
        self.serial = SerialExecution() if measured_work and execution_issuer(sources) else None
        kinds = set().union(*(p['kinds'] for p in self.sources.values()))
        self.services = (ServiceFrames(RESOURCE in kinds, bool(kinds & SECONDARY_INPUTS),
                                      bool(kinds & lineage.CHANNELS)) if kinds & SERVICE else None)
        self.usage = usage.UsageHistory() if kinds & usage.TYPES else None
        authority = mandate_issuer(sources) if measured_work else None
        self.mandates = (Mandates(revocable=REVIEW in sources[authority]['kinds'],
                                  report_withdrawal=sources[authority].get('report_withdrawal', False),
                                  renew_each_tick=sources[authority].get('renew_each_tick', False))
                         if authority else None)
        self.pending = deque()
        self.assertions = {}
        self.active = []
        self.completion = None
        self.last_received = self.last_tick = -1
        self.pickup = None
        if pickup_policy is not None:
            from .task_pickup import PickupHistory
            require(self.services is not None and self.services.linked and self.serial is not None,
                    'pickup requires operation lineage')
            self.pickup = PickupHistory(self.key, pickup_policy, sources)
        self.route_policy = route_policy
        if route_policy is not None:
            from .task_route_pairs import check_policy
            require(self.services is not None and self.services.linked and self.serial is not None
                    and self.pickup is None and self.mandates is None,
                    'route check requires an isolated operation lineage')
            check_policy(route_policy, sources)
            self.route_cuts = set()
        self.effect_policy = effect_policy
        if effect_policy is not None:
            from .task_version_effect import check_policy
            require(route_policy is not None, "version effects require routed observations")
            check_policy(effect_policy, sources, route_policy)
            self.effect_cuts = set()
        require(type(require_trigger) is bool and
                (not require_trigger or (version_two and not measured_work)),
                'trigger binding requires isolated task context')
        self.require_trigger = require_trigger
        self.selection_policy = selection_policy
        if selection_policy is not None:
            from .task_selection import check_policy
            require(version_two and not measured_work and pickup_policy is None
                    and route_policy is None and effect_policy is None,
                    'selection requires an isolated task context')
            check_policy(selection_policy, sources)
            self.selection_consumed = False

    def receive_pickup(self, evidence_id, source_id, snapshot, received_ns):
        require(self.pickup is not None and natural(received_ns)
                and received_ns >= max(self.last_received, self.last_tick)
                and names([evidence_id]) and evidence_id not in self.assertions,
                'invalid or repeated assignment receipt')
        self.pickup.add(source_id, evidence_id, snapshot, received_ns)
        self.assertions[evidence_id] = ('assignment_snapshot',)
        self.last_received = received_ns

    def receive(self, evidence_id, source_id, body, received_ns):
        item = read_observation(self.key, self.sources, self.version_two, evidence_id, source_id, body, received_ns,
                                measured_work=self.queue is not None)
        self._enqueue(item)

    def _enqueue(self, item):
        require(item.task_key == self.key, 'observation routed to another task')
        require(item.available_ns >= max(self.last_received, self.last_tick), 'retroactive receipt')
        signature = (item.source_id, item.kind, item.start_ns, item.member_ids, item.work_token, item.census,
                     item.registration, item.fingerprint, item.execution_version, item.scope, item.revoked, item.frame)
        self.last_received = item.available_ns
        if item.evidence_id in self.assertions:
            require(self.assertions[item.evidence_id] == signature, 'conflicting reuse of an evidence ID')
            return
        self.assertions[item.evidence_id] = signature
        self.pending.append(item)

    def _valid_until(self, phases, witnesses):
        """Conservative exclusive expiry of the facts supporting a singleton at this tick."""
        if len(phases) != 1:
            return None
        phase = phases[0]
        required = {'benign_exclusive_task'}
        code = None
        if phase != 'q0':
            kind, code = PHASE_REQUIREMENTS[phase]
            required = {'incident_exclusive_task', INVENTORY, kind}
        ends = [w.end_ns for w in witnesses if w.kind in required]
        if code is not None:
            ends.append(self.queue.end)
        return min(ends)

    def decide(self, tick_ns, *, work_source_invalid=False, route_frames=None, effect_frames=None,
               selection=None, choice_path=None, trigger=None):
        require(trigger is None or self.require_trigger, 'unexpected trigger evidence')
        require(selection is None or self.selection_policy is not None, 'unexpected comparison')
        require(choice_path is None or (self.selection_policy is not None and
                                        self.selection_policy.path_source is not None),
                'unexpected assignment history')
        require(effect_frames is None or self.effect_policy is not None, 'unexpected effect evidence')
        require(route_frames is None or self.route_policy is not None, 'unexpected route evidence')
        before_lineage = ()
        require(natural(tick_ns) and tick_ns > self.last_tick, 'expected increasing observation ticks')
        previous_tick = self.last_tick
        self.last_tick = tick_ns
        if self.pickup is not None:
            self.pickup.advance(tick_ns)
        while self.pending and self.pending[0].available_ns < tick_ns:
            item = self.pending.popleft()
            if item.kind in usage.TYPES:
                self.usage.receive(item)
                continue
            if item.frame is not None:
                self.services.receive(item)
                continue
            if item.kind in MANDATE_TYPES:
                self.mandates.receive(item)
                continue
            if self.serial is not None:
                self.serial.receive(item)
                if item.kind == EXECUTION:
                    continue
            if item.kind == OPERATION:
                self.register.receive(item)
                continue
            if item.kind in WORK_SOURCES:
                if not work_source_invalid:
                    self.queue.receive(item)
                continue
            if item.kind == COMPLETION and (self.completion is None or
                    (item.available_ns, item.evidence_id) < (self.completion.available_ns, self.completion.evidence_id)):
                self.completion = item
            if self.inventories is not None:
                self.inventories.receive(item)
            self.active.append(item)
        self.active = [w for w in self.active if w.end_ns > tick_ns]
        active = self.active
        if self.require_trigger:
            from .task_trigger import scope
            # One prospective decision per fixed launch. Any subsequent
            # observation needs a new, independently bound task attempt.
            active, link, scoped = scope(self.key, trigger if previous_tick < 0 and
                                         self.completion is None else None, tick_ns, active)
            if choice_path is not None:
                from .task_choice_path import ChoicePath
                if (link.status != 'unique' or type(choice_path) is not ChoicePath
                        or not natural(choice_path.recorded_ns)
                        or choice_path.recorded_ns <= trigger.launch.at):
                    choice_path = None
            # A local observation is bound separately to this execution.
            # Losing its upstream cause need not erase the observed action.
            if selection is not None:
                from .task_selection import Comparison
                if (link.status == 'no_launch' or type(selection) is not Comparison
                        or not natural(selection.recorded_ns)
                        or selection.recorded_ns <= trigger.launch.at):
                    selection = None
        if self.serial is not None:
            status, receipt = self.serial.current(self.register, tick_ns)
            if status == 'current':
                active = [w for w in active if w.start_ns >= self.register.latest.start_ns]
        work = dict.fromkeys(CODES, UNKNOWN)
        snapshot_ns, queue_status, work_used = None, 'not_received', False
        active_tokens = {}
        work_ids = []
        witnesses = []
        if self.completion is not None:
            row = {'phases': list(PHASES), 'reason': COMPLETION, 'evidence_ids': [self.completion.evidence_id]}
            context_phases = row['phases']
            context_ids = row['evidence_ids']
            queue_status = 'task_closed'
        else:
            witnesses, reason, census_ids = (self.inventories.resolve(active) if self.inventories is not None
                                              else (active, None, []))
            point = dict.fromkeys(CODES, 0)
            row = interpret(self.key[:5], tick_ns, point, work, witnesses)
            context_phases = row['phases']
            context_ids = row['evidence_ids']
            if reason and (row['reason'] == 'incident_task_mechanism_open' or reason == 'superseded_task_context'):
                context_ids = sorted(set(context_ids).union(census_ids))
            if self.queue is not None and work_source_invalid:
                queue_status = 'work_source_invalid'
            elif self.queue is not None:
                work, active_tokens, snapshot_ns, queue_status = self.queue.snapshot(tick_ns)
                if snapshot_ns is not None:
                    context_row = row
                    row = interpret(self.key[:5], tick_ns, point, work, witnesses,
                                    snapshot_ns=snapshot_ns, work_tokens=active_tokens)
                    work_used = row['phases'] != context_phases
                    # Preserve the measured snapshot for audit, but never
                    # renew a work-dependent phase on an earlier interval.
                    if (work_used and self.mandates is not None and self.mandates.renew_each_tick
                            and snapshot_ns < previous_tick):
                        row = dict(context_row, reason='stale_work_tick')
                        work_used = False
                work_ids = sorted(self.queue.ids | self.queue.conflict_ids)
                row['evidence_ids'] = sorted(set(row['evidence_ids']).union(work_ids))
            if reason and (row['reason'] == 'incident_task_mechanism_open' or reason == 'superseded_task_context'):
                row['reason'] = reason
                row['evidence_ids'] = sorted(set(row['evidence_ids']).union(census_ids))
        lifetime = {'task_applicability': 'closed' if self.completion is not None else 'unverified'}
        version = 2 if self.version_two else 1
        work_details = {}
        telemetry = 'unknown'
        if self.queue is not None:
            version = 3
            telemetry = 'observed' if snapshot_ns is not None else 'unknown'
            work_details = {'work_at_snapshot': work, 'snapshot_ns': snapshot_ns, 'queue_status': queue_status,
                            'valid_until_ns': self._valid_until(row['phases'], witnesses),
                            'work_evidence_ids': work_ids, 'context_only_evidence_ids': context_ids}
            if isinstance(self.queue, PairedWorkSnapshots):
                work_details['work_observation_mode'] = (self.queue.mode if not work_source_invalid
                                                         and self.completion is None else 'unresolved')
        result = {**binding_fields(self.key), 'tick_ns': tick_ns, 'issued_ns': None,
                **(lifetime if self.version_two else {}), **work_details,
                'phases': row['phases'], 'context_only_phases': context_phases, 'work_evidence_used': work_used,
                'reason': row['reason'], 'evidence_ids': row['evidence_ids'],
                'observer_profile': f'Lab02-context-task-replay/{version}', 'telemetry': telemetry}
        if self.register is not None:
            empty_cut = (self.services is not None and RESOURCE in self.services.inputs
                         and queue_status == 'complete_census' and not self.queue.census.items)
            self.register.check(result, active, active_tokens, allow_empty_queue=empty_cut)
            if self.serial is not None:
                if status == 'current':
                    views = (self.queue.views.values() if isinstance(self.queue, PairedWorkSnapshots)
                             else [self.queue])
                    if any(stamp >= self.register.latest.start_ns and
                           any(item[0] != receipt.work_token for item in census.items)
                           for view in views for stamp, (census, _) in view.history.items()):
                        status = 'overlapping_execution'
                self.serial.enforce(result, status, receipt)
                if self.usage is not None:
                    self.usage.report(result, self.register, receipt, self.queue)
                if self.services is not None:
                    if self.services.secondary:
                        result['secondary_mode'] = True
                    self.services.refine(result, self.register, receipt, active, self.queue)
                    if self.services.linked:
                        if self.route_policy is not None:
                            before_lineage = tuple(result['phases'])
                        lineage.refine(result, self.services, self.register, receipt, self.queue,
                                       pickup=self.pickup)
                if self.mandates is not None:
                    self.mandates.enforce(result, self.queue, previous_tick=previous_tick)
        if self.pickup is not None:
            result.update(observer_profile='Lab02-pickup-shadow/1',
                          automatic_defender_action_authorized=False, shadow_pickup=True)
        if self.route_policy is not None:
            from .task_route_pairs import guarded
            result = guarded(result, before_lineage, self.sources, self.route_policy,
                             {} if route_frames is None else route_frames, self.route_cuts, previous_tick)
            if self.effect_policy is not None:
                from .task_version_effect import inspect
                return inspect(result, before_lineage, self.effect_policy,
                               {} if effect_frames is None else effect_frames,
                               self.services, self.effect_cuts, previous_tick)
        if self.selection_policy is not None:
            from .task_selection import observe
            result = observe(result, self.key, self.selection_policy, selection,
                             previous_tick, self.selection_consumed)
            if result["selection_status"] == "observed":
                self.selection_consumed = True
            if self.selection_policy.path_source is not None:
                from .task_choice_path import condition
                condition(result, self.key, self.selection_policy, selection, choice_path)
        if self.require_trigger:
            result.update(observer_profile='Lab02-trigger-shadow/1',
                          trigger_status=link.status, trigger_mode=link.mode,
                          trigger_later_change_seen=link.later_change_seen,
                          trigger_scoped=scoped and result["reason"] != "superseded_task_context",
                          automatic_defender_action_authorized=False, valid_until_ns=None)
        return result


def observation_archive(folder, manifest_sha):
    root = Path(folder).resolve(strict=True)
    manifest = parse(pinned(anchored(root, 'observations.json'), manifest_sha))
    require(isinstance(manifest, dict) and set(manifest) == {'profile', 'roster_sha256', 'online_evidence', 'sources'}
            and manifest['profile'] in (LEGACY_INPUT, INVENTORY_INPUT, WORK_INPUT)
            and isinstance(manifest['online_evidence'], dict), 'invalid observation-only manifest')
    version_two = manifest['profile'] != LEGACY_INPUT
    measured_work = manifest['profile'] == WORK_INPUT
    sources = manifest['sources']
    validate_sources(sources, version_two=version_two, measured_work=measured_work)
    roster = parse(pinned(anchored(root, 'roster.json'), manifest['roster_sha256']))
    enrollment = roster_index(roster, task_bound=True)
    events = defaultdict(list)
    for ref, entry in manifest['online_evidence'].items():
        receipt, raw = load_task_observation(root, ref, entry)
        key = binding(receipt, task_bound=True)
        require(key in enrollment, 'observation outside enrolled tasks')
        events[key].append(read_observation(key, sources, version_two, ref, receipt['source_id'],
                                            parse(raw), receipt['available_ns'], measured_work=measured_work))
    return enrollment, sources, events, version_two, measured_work


def replay(folder, manifest_sha):
    """Reproduce each task in isolation. Use task_cohort.replay for concurrent evidence."""
    enrollment, sources, events, version_two, measured_work = observation_archive(folder, manifest_sha)
    for key, (origin, period, count, _) in enrollment.items():
        observer = TaskPhaseObserver(key, sources, version_two=version_two, measured_work=measured_work)
        for item in sorted(events[key], key=lambda w: w.available_ns):
            observer._enqueue(item)
        for i in range(1, count + 1):
            yield observer.decide(origin + i * period)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    for row in replay(args.archive, args.manifest_sha256):
        print(json.dumps(row, sort_keys=True, allow_nan=False))


if __name__ == '__main__':
    main()
