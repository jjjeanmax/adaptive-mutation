"""Passive veto on a current phase if the serving process cannot confirm the command.

A service witness must be enrolled separately from the launch and worker logs.
It only checks a binding. It must not be used to manufacture an incident label.
"""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import task_cohort as joint
from .evaluate import binding, natural, parse, pinned, require, roster_index
from .task_assignment import verified
from .task_delegation import Control, DelegatedCohort, GRANT, USE, named, signature
from .task_lineage import DISPATCH, RUNTIME
from .task_replay import distinct_sources, observation_archive
from .task_service import REQUEST
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-serving-command/1'
FIELDS = {'binding', 'task_id', 'kind', 'operation_id', 'operation_version',
          'root', 'job', 'process', 'tx', 'observed_ns', 'asof_ns', 'active'}


@dataclass(frozen=True)
class Witness:
    available_ns: int
    evidence_id: str
    body: dict


def compare_launch(sent, running, service_parent):
    """No majority vote. Two aliases of the same upstream record can agree."""
    if not named(sent, running, service_parent):
        return 'missing_command'
    if sent != running or running != service_parent:
        return 'disputed_command'
    return 'matched_command'


def witness(event, at):
    b = event['body']
    require(set(b) == FIELDS and b['kind'] == 'service_command'
            and named(*(b[k] for k in ('operation_id','root','job','process','tx')))
            and natural(b['operation_version']) and b['operation_version'] > 0
            and all(map(natural, (b['observed_ns'], b['asof_ns'], at)))
            and b['observed_ns'] <= b['asof_ns'] <= at and type(b['active']) is bool,
            'invalid service command observation')
    return Witness(at, event['evidence_id'], b)


class CommandCohort(DelegatedCohort):
    def __init__(self, keys, sources, policy, service_source, max_age_ns):
        super().__init__(keys, sources, policy)
        require(named(service_source) and distinct_sources([*self.enrolled, service_source])
                and natural(max_age_ns) and max_age_ns > 0, 'invalid service command source')
        self.reader = service_source
        self.freshness = max_age_ns
        self.enrolled = self.enrolled | {service_source}
        self.witnesses = {}
        self.observed = defaultdict(dict)
        self.finished = {}

    def events(self, batch):
        for at, line in batch:
            event = envelope(line, self.enrolled)
            if event['source_id'] == self.reader:
                yield binding(event['body'], task_bound=True), witness(event, at)
            else:
                yield from super().events([(at, line)])

    def _record(self, key, item, tick):
        if not isinstance(item, Witness):
            super()._record(key, item, tick)
            if isinstance(item, Control) and item.body['kind'] in (GRANT, USE):
                b = item.body
                op = key, b['operation_id'], b['operation_version']
                ref = item.evidence_id
                self.observed['root',b['root']].setdefault(op, ref)
                self.observed['control_root',op].setdefault(b['root'], ref)
                if item.body['kind'] == USE:
                    self.observed['process',key[:3],b['process']].setdefault(op, ref)
                    identity = (b['process'], b['tx'], b['client'], b['endpoint'])
                    self.observed['control_use',op].setdefault(identity, ref)
            return
        require(key in self.observers and self.last <= item.available_ns < tick
                and item.evidence_id not in self.seen and self.counts[key] < MAX_OBSERVATIONS,
                'invalid or repeated service witness')
        self.seen.add(item.evidence_id)
        self.counts[key] += 1
        self.ledger.supplement(key, item)
        b = item.body
        op = key, b['operation_id'], b['operation_version']
        instance = (b['root'], b['job'], b['process'], b['tx'], b['observed_ns'])
        self.observed['operation',op].setdefault(instance, item.evidence_id)
        self.observed['root',b['root']].setdefault(op, item.evidence_id)
        # A partial service report for a peer can already disprove exclusivity
        # of this process or dispatched job even without that peer's scheduler log.
        for field in ('job', 'process'):
            self.observed[field,key[:3],b[field]].setdefault(op, item.evidence_id)
        if not b['active']:
            self.finished.setdefault(op, item.evidence_id)
        if op not in self.witnesses or self.witnesses[op].body['asof_ns'] < b['asof_ns']:
            self.witnesses[op] = item

    def _row(self, key, tick):
        base = super()._row(key, tick)
        base['observer_profile'] = PROFILE
        return base

    def _finalize(self, key, tick, observer, row):
        base = super()._finalize(key, tick, observer, row)
        if len(base['phases']) != 1:
            return base
        refs = set(base['evidence_ids'])

        def stop(reason):
            return joint.decision(key, tick, reason, refs=refs)

        if row.get('lineage_status') not in ('ordered', 'linked') or not verified(row):
            return stop('unverified_execution')
        claim = row['operation_binding']
        op = key, claim['operation_id'], claim['operation_version']
        item = self.witnesses.get(op)
        if item is None:
            return stop('missing_command')
        b = item.body
        refs.add(item.evidence_id)
        if op in self.finished:
            refs.add(self.finished[op])
            return stop('finished_command')
        frames = observer.services.latest
        dispatch = dict(frames[DISPATCH].frame.rows)
        running = dict(frames[RUNTIME].frame.rows)
        root, = dispatch
        job, _, _ = dispatch[root]
        process, started, _ = running[root]
        for changes in (self.observed['operation',op], self.observed['root',root],
                        self.observed['root',b['root']], self.observed['job',key[:3],job],
                        self.observed['process',key[:3],process]):
            if len(changes) > 1:
                refs.update(changes.values())
                return stop('conflicting_service_witness')
        calls = dict(frames[REQUEST].frame.rows)
        if (compare_launch(root, next(iter(running)), b['root']) != 'matched_command'
                or (b['job'], b['process']) != (job, process)
                or set(calls) != {b['tx']}):
            return stop('disputed_command')
        # A grant cannot refute incident membership. A positive contradiction
        # about who executed this call invalidates even an incident singleton.
        src, dst, _, _ = calls[b['tx']]
        for field, expected in (('control_root',root),
                                ('control_use',(process,b['tx'],src,dst))):
            claims = self.observed[field,op]
            if any(value != expected for value in claims):
                refs.update(claims.values())
                return stop('conflicting_control_identity')
        expires = min(base['valid_until_ns'], b['asof_ns'] + self.freshness)
        if not (started <= b['observed_ns'] <= claim['asof_ns']
                <= row['service_cut_ns'] <= b['asof_ns'] and tick < expires):
            return stop('outdated_service_witness')
        base.update(evidence_ids=sorted(refs), valid_until_ns=expires, command_verified=True)
        return base


def live(roster, sources, registration, policy, service_source, max_age_ns):
    grids = roster_index(roster, task_bound=True)
    guard = CommandCohort(grids, sources, policy, service_source, max_age_ns)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, sidecar_sha, policy, service_source, max_age_ns):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(Path(folder)/'service_command.json', sidecar_sha))
    require(isinstance(doc, dict) and set(doc) == {'profile', 'archive_sha256', 'receipts'}
            and doc['profile'] == PROFILE and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid service command archive')
    guard = CommandCohort(grids, sources, policy, service_source, max_age_ns)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and set(entry) == {'available_ns','event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in (policy.authority, policy.inventory, service_source),
                'invalid control receipt')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
