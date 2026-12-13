"""Replay a pinned, observation-only archive into retrospective task-scoped phase rows."""
import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
import json
from pathlib import Path

from .evaluate import (anchored, binding, binding_fields, load_task_observation, names, natural, parse,
                       pinned, require, roster_index)
from .relation import CODES, KINDS, PHASE_REQUIREMENTS, PHASES, UNKNOWN, interpret


LEGACY_INPUT = 'Lab02-task-observer-input/1'
INVENTORY_INPUT = 'Lab02-task-observer-input/2'
INVENTORY = 'mechanism_inventory_complete'
PROVENANCE = 'task_provenance_recorded'
COMPLETION = 'task_completion_recorded'
MECHANISMS = frozenset(kind for kind, _ in PHASE_REQUIREMENTS.values())


def validate_sources(sources, *, version_two=True):
    allowed = KINDS | {PROVENANCE, COMPLETION} if version_two else KINDS
    require(isinstance(sources, dict) and names(list(sources)), 'invalid source registry')
    for policy in sources.values():
        require(isinstance(policy, dict) and set(policy) == {'kinds', 'max_age_ns'}
                and names(policy['kinds']) and set(policy['kinds']) <= allowed
                and natural(policy['max_age_ns']) and policy['max_age_ns'] > 0,
                'invalid source kinds or maximum age')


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
    work_token = None  # No queue feed is registered by either input profile.


def read_observation(key, sources, version_two, ref, source, body, received_ns):
    require(isinstance(ref, str) and ref.strip(), 'nonempty evidence ID required')
    require(isinstance(body, dict) and isinstance(body.get('kind'), str), 'invalid observation kind')
    fields = {'kind', 'source_id', 'binding', 'task_id', 'asof_ns'}
    kind = body['kind']
    members = None
    if version_two and kind == INVENTORY:
        fields.add('member_ids')
        ids = body.get('member_ids')
        require(names(ids) and ids, 'inventory requires nonempty unique mechanism evidence IDs')
        members = frozenset(ids)
    require(set(body) == fields, 'expected atomic operational assertion without reference labels or future end')
    require(isinstance(source, str) and source in sources and body['source_id'] == source and
            binding(body, task_bound=True) == key and kind in sources[source]['kinds'],
            'unregistered issuer, kind or foreign binding')
    asof = body['asof_ns']
    require(natural(received_ns) and natural(asof) and asof <= received_ns, 'invalid as-of or receipt time')
    return TaskObservation(key[:5], kind, asof, asof + sources[source]['max_age_ns'],
                           received_ns, ref, source, members)


class TaskInventories:
    """Track only received records for one enrolled task in one clock domain."""

    def __init__(self):
        self.latest_by_issuer = {}
        self.latest_mechanism_time = -1
        self.latest_mechanism_ids = set()

    def receive(self, witness):
        if witness.kind == INVENTORY:
            issuer = witness.source_id
            self.latest_by_issuer[issuer] = max(self.latest_by_issuer.get(issuer, -1), witness.start_ns)
        elif witness.kind in MECHANISMS:
            if witness.start_ns > self.latest_mechanism_time:
                self.latest_mechanism_time = witness.start_ns
                self.latest_mechanism_ids.clear()
            if witness.start_ns == self.latest_mechanism_time:
                self.latest_mechanism_ids.add(witness.evidence_id)

    def resolve(self, active):
        """Suppress incomplete inventories before evaluating the phase relation."""
        observations = [w for w in active if w.kind != INVENTORY]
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


class TaskPhaseObserver:
    """Causal estimator shared by archive replay and locally timed observation intake."""

    def __init__(self, key, sources, *, version_two=True):
        require(isinstance(key, (tuple, list)) and len(key) == 6 and
                all(isinstance(s, str) and s.strip() for s in key), 'expected six task binding fields')
        validate_sources(sources, version_two=version_two)
        self.key = tuple(key)
        self.sources = {name: {'kinds': frozenset(p['kinds']), 'max_age_ns': p['max_age_ns']}
                        for name, p in sources.items()}
        self.version_two = version_two
        self.inventories = TaskInventories() if version_two else None
        self.pending = deque()
        self.assertions = {}
        self.active = []
        self.completion = None
        self.last_received = self.last_tick = -1

    def receive(self, evidence_id, source_id, body, received_ns):
        item = read_observation(self.key, self.sources, self.version_two, evidence_id, source_id, body, received_ns)
        self._enqueue(item)

    def _enqueue(self, item):
        require(item.available_ns >= max(self.last_received, self.last_tick), 'retroactive receipt')
        signature = (item.source_id, item.kind, item.start_ns, item.member_ids)
        self.last_received = item.available_ns
        if item.evidence_id in self.assertions:
            require(self.assertions[item.evidence_id] == signature, 'conflicting reuse of an evidence ID')
            return
        self.assertions[item.evidence_id] = signature
        self.pending.append(item)

    def decide(self, tick_ns):
        require(natural(tick_ns) and tick_ns > self.last_tick, 'expected increasing observation ticks')
        self.last_tick = tick_ns
        while self.pending and self.pending[0].available_ns < tick_ns:
            item = self.pending.popleft()
            if item.kind == COMPLETION and (self.completion is None or
                    (item.available_ns, item.evidence_id) < (self.completion.available_ns, self.completion.evidence_id)):
                self.completion = item
            if self.inventories is not None:
                self.inventories.receive(item)
            self.active.append(item)
        self.active = [w for w in self.active if w.end_ns > tick_ns]
        if self.completion is not None:
            row = {'phases': list(PHASES), 'reason': COMPLETION, 'evidence_ids': [self.completion.evidence_id]}
        else:
            witnesses, reason, census_ids = (self.inventories.resolve(self.active) if self.inventories is not None
                                              else (self.active, None, []))
            row = interpret(self.key[:5], tick_ns, dict.fromkeys(CODES, 0), dict.fromkeys(CODES, UNKNOWN), witnesses)
            if reason and row['reason'] == 'incident_task_mechanism_open':
                row['reason'] = reason
                row['evidence_ids'] = sorted(set(row['evidence_ids']).union(census_ids))
        lifetime = {'task_applicability': 'closed' if self.completion is not None else 'unverified'}
        return {**binding_fields(self.key), 'tick_ns': tick_ns, 'issued_ns': None,
                **(lifetime if self.version_two else {}),
                'phases': row['phases'], 'context_only_phases': row['phases'], 'work_evidence_used': False,
                'reason': row['reason'], 'evidence_ids': row['evidence_ids'],
                'observer_profile': ('Lab02-context-task-replay/2' if self.version_two else
                                     'Lab02-context-task-replay/1'), 'telemetry': 'unknown'}


def replay(folder, manifest_sha):
    root = Path(folder).resolve(strict=True)
    manifest = parse(pinned(anchored(root, 'observations.json'), manifest_sha))
    require(isinstance(manifest, dict) and set(manifest) == {'profile', 'roster_sha256', 'online_evidence', 'sources'}
            and manifest['profile'] in (LEGACY_INPUT, INVENTORY_INPUT)
            and isinstance(manifest['online_evidence'], dict), 'invalid observation-only manifest')
    version_two = manifest['profile'] == INVENTORY_INPUT
    sources = manifest['sources']
    validate_sources(sources, version_two=version_two)
    roster = parse(pinned(anchored(root, 'roster.json'), manifest['roster_sha256']))
    enrollment = roster_index(roster, task_bound=True)
    events = defaultdict(list)
    for ref, entry in manifest['online_evidence'].items():
        receipt, raw = load_task_observation(root, ref, entry)
        key = binding(receipt, task_bound=True)
        require(key in enrollment, 'observation outside enrolled tasks')
        events[key].append(read_observation(key, sources, version_two, ref, receipt['source_id'],
                                            parse(raw), receipt['available_ns']))
    for key, (origin, period, count, _) in enrollment.items():
        observer = TaskPhaseObserver(key, sources, version_two=version_two)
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
