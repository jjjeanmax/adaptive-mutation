"""Passive two-sided consistency check of a task estimate against its original scope.

An independently registered instruction and a destination observed by the
receiver can veto an attribution. Compliance alone never supplies a phase.
"""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import task_cohort as joint
from .evaluate import binding, natural, parse, pinned, require, roster_index
from .task_assignment import verified
from .task_delegation import actual, named, signature
from .task_lineage import DISPATCH, RUNTIME, ORDERS
from .task_replay import distinct_sources, observation_archive
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-request-scope/1'
REQUEST = 'original_instruction'
DESTINATION = 'receiver_destination'
ACTIONS = {'items': 'q1', 'access': 'q2', 'lookup': 'q3', 'channel': 'q4', 'retain': 'q5'}
BOTH = {'binding', 'task_id', 'kind', 'operation_id', 'operation_version',
        'root', 'job', 'process', 'tx', 'client', 'endpoint', 'target', 'asof_ns'}


@dataclass(frozen=True)
class Policy:
    initiator: str
    receiver: str
    max_age_ns: int


@dataclass(frozen=True)
class Record:
    available_ns: int
    evidence_id: str
    body: dict


def read(event, arrived, policy):
    b = event['body']
    original = event['source_id'] == policy.initiator
    fields = {'action', 'ticket', 'end_ns'} if original else set()
    require(set(b) == BOTH | fields and b['kind'] == (REQUEST if original else DESTINATION)
            and all(named(b[k]) for k in BOTH - {'binding', 'operation_version', 'asof_ns'})
            and natural(b['operation_version']) and b['operation_version'] > 0
            and natural(arrived) and natural(b['asof_ns']) and b['asof_ns'] <= arrived,
            'invalid scope observation')
    if original:
        require(named(b['ticket'], b['action']) and b['action'] in ACTIONS
                and natural(b['end_ns']) and b['end_ns'] > b['asof_ns'], 'invalid instruction')
    return Record(arrived, event['evidence_id'], b)


class Intake(joint.Cohort):
    """Two independent, immutable primary records per operation, with one clock."""

    def __init__(self, keys, sources, policy):
        super().__init__(keys, sources)
        require(named(policy.initiator, policy.receiver)
                and distinct_sources([*sources, policy.initiator, policy.receiver])
                and natural(policy.max_age_ns) and policy.max_age_ns > 0, 'invalid intake policy')
        self.policy = policy
        self.sources = sources
        self.enrolled = set(sources) | {policy.initiator, policy.receiver}
        self.records = defaultdict(dict)
        self.owners = defaultdict(dict)

    def events(self, batch):
        for arrived, line in batch:
            event = envelope(line, self.enrolled)
            if event['source_id'] in self.sources:
                yield from joint.events([(arrived, line)], self.sources)
            else:
                key = binding(event['body'], task_bound=True)
                yield key, read(event, arrived, self.policy)

    def _record(self, key, item, tick):
        if not isinstance(item, Record):
            return super()._record(key, item, tick)
        ref, b = item.evidence_id, item.body
        require(key in self.observers and self.last <= item.available_ns < tick
                and ref not in self.seen and self.counts[key] < MAX_OBSERVATIONS,
                'invalid instruction registration')
        self.seen.add(ref)
        self.counts[key] += 1
        self.ledger.supplement(key, item)
        op = key, b['operation_id'], b['operation_version']
        self.records[op, b['kind']][ref] = item
        for field in ('root', 'ticket', 'process', 'job'):
            if field in b:
                scope = key[:3] if field in ('process', 'job') else ()
                self.owners[scope, field, b[field]].setdefault(op, ref)

    def _row(self, key, tick):
        row = super()._row(key, tick)
        row['observer_profile'] = PROFILE
        return row

    def _finalize(self, key, tick, observer, row):
        result = super()._finalize(key, tick, observer, row)
        if len(result['phases']) != 1:
            return result
        refs = set(result['evidence_ids'])
        if (row.get('lineage_status') not in ('ordered', 'linked') or not verified(row)
                or row.get('service_status') != 'matched'):
            return joint.decision(key, tick, 'unverified_assignment', refs=refs)
        frames = observer.services.latest
        usage = actual(frames, key[3])
        if not usage:
            return joint.decision(key, tick, 'unresolved_use', refs=refs)
        tx, client, endpoint, action, saved = usage
        if action not in ACTIONS or result['phases'][0] not in ('q0', ACTIONS[action]):
            return joint.decision(key, tick, 'unresolved_mechanism', refs=refs)

        def uncertain(reason):
            return joint.decision(key, tick, reason, ('q0', ACTIONS[action]), refs=refs)

        claim = row['operation_binding']
        op = key, claim['operation_id'], claim['operation_version']
        pair = [self.records[op, kind] for kind in (REQUEST, DESTINATION)]
        for records in pair:
            refs.update(records)
        if any(len(x) > 1 for x in pair):
            return uncertain('duplicate_scope_record')
        if not all(pair):
            return uncertain('missing_scope_evidence')
        original, receiver = (next(iter(x.values())) for x in pair)
        order, dest = original.body, receiver.body
        root, (job, sent, _) = frames[DISPATCH].frame.rows[0]
        proc = dict(frames[RUNTIME].frame.rows)[root][0]
        identity = dict(root=root, job=job, process=proc, tx=tx, client=client, endpoint=endpoint)
        for field, value in (('root', root), ('job', job), ('process', proc), ('ticket', order['ticket'])):
            scope = key[:3] if field in ('process', 'job') else ()
            owners = self.owners[scope, field, value]
            if len(owners) > 1:
                refs.update(owners.values())
                return uncertain('shared_scope_identity')
        if any(b[k] != v for b in (order, dest) for k, v in identity.items()):
            return uncertain('foreign_scope_identity')
        expires = min(result['valid_until_ns'], order['end_ns'],
                      *(b['asof_ns'] + self.policy.max_age_ns for b in (order, dest)))
        if not (original.available_ns < sent and row['service_cut_ns'] <= dest['asof_ns']
                and tick < expires):
            return uncertain('scope_outside_window')
        if saved is not None and saved != dest['target']:
            return uncertain('unconfirmed_destination')
        routine = result['phases'] == ['q0']
        if routine and dict(frames[ORDERS].frame.rows)[root][0] != order['ticket']:
            return uncertain('different_ticket')
        conforms = order['action'] == action and order['target'] == dest['target']
        if routine != conforms:
            return uncertain('scope_disagreement')
        result.update(evidence_ids=sorted(refs), valid_until_ns=expires, scope_consistent=True)
        return result


def live(roster, sources, registration, policy):
    grids = roster_index(roster, task_bound=True)
    guard = Intake(grids, sources, policy)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, scope_sha, policy):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(Path(folder)/'intake.json', scope_sha))
    require(isinstance(doc, dict) and set(doc) == {'profile', 'archive_sha256', 'receipts'}
            and doc['profile'] == PROFILE and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid intake archive')
    guard = Intake(grids, sources, policy)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and set(entry) == {'available_ns','event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in (policy.initiator, policy.receiver),
                'invalid intake receipt')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
