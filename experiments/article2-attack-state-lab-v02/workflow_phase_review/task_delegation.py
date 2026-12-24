"""Passive vetoes on execution identity and, for routine tasks, delegated authority."""
from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path

from . import task_cohort as joint
from .evaluate import binding, names, natural, parse, pinned, require, roster_index
from .task_lineage import DISPATCH, ORDERS, RUNTIME
from .task_replay import distinct_sources, observation_archive
from .task_service import REQUEST, RESOURCE, SECONDARY_RESULTS
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-delegated-order/1'
GRANT, USE = 'grant_snapshot', 'use_snapshot'
ACTIONS = {'lookup', 'retain', 'items', 'access', 'channel'}
COMMON = {'binding', 'task_id', 'kind', 'asof_ns'}
LINK = {'operation_id', 'operation_version', 'root', 'ticket', 'principal',
        'owner', 'endpoint', 'generation', 'leaf'}
ACTUAL = {'process', 'tx', 'client', 'observed_ns'}
EDGE = {'id', 'parent', 'issuer', 'holder', 'start_ns', 'end_ns', 'uses', 'object_id'}


@dataclass(frozen=True)
class Policy:
    authority: str
    inventory: str
    max_age_ns: int


@dataclass(frozen=True)
class Control:
    available_ns: int
    evidence_id: str
    body: dict


def named(*values):
    return all(isinstance(s, str) and s.strip() for s in values)


def valid_edge(edge):
    if not (isinstance(edge, dict) and set(edge) == EDGE):
        return False
    parent, obj, uses = edge['parent'], edge['object_id'], edge['uses']
    return (named(edge['id'], edge['issuer'], edge['holder'])
            and (parent is None or named(parent))
            and natural(edge['start_ns']) and natural(edge['end_ns'])
            and edge['start_ns'] < edge['end_ns']
            and names(uses) and uses and set(uses) <= ACTIONS
            and (named(obj) if 'retain' in uses else obj is None))


def control(event, at, policy):
    b = event['body']
    kind, stamp = b.get('kind'), b.get('asof_ns')
    require(natural(stamp) and natural(at) and stamp <= at, 'invalid control receipt')
    authority = event['source_id'] == policy.authority
    require(kind in (('revoke', GRANT) if authority else ('retire', USE)), 'wrong control source')
    if kind in ('retire', 'revoke'):
        require(set(b) == COMMON | {'id'} and named(b['id']), 'invalid withdrawal')
    else:
        fields = {'chain'} if authority else ACTUAL
        require(set(b) == COMMON | LINK | fields and named(*(b[k] for k in LINK-{'operation_version'}))
                and natural(b['operation_version']) and b['operation_version'], 'invalid binding')
        if authority:
            chain = b['chain']
            require(isinstance(chain, list) and 1 <= len(chain) <= 16
                    and all(valid_edge(e) and e['start_ns'] <= stamp for e in chain),
                    'invalid chain')
        else:
            require(named(b['process'], b['tx'], b['client']) and natural(b['observed_ns'])
                    and b['observed_ns'] <= stamp, 'invalid use')
    return Control(at, event['evidence_id'], b)


def actual(frames, scope):
    """Match exactly one operation. Additional calls cannot inherit its permission."""
    requests = frames[REQUEST].frame.rows
    if len(requests) != 1:
        return None
    tx, (client, dst, _, fields) = requests[0]
    asset = dict(frames[RESOURCE].frame.rows).get(dst)
    if not asset or asset[0] != scope or len(fields) != 1:
        return None
    action, obj = fields[0], None
    results = frames[SECONDARY_RESULTS].frame.rows
    if action == 'content':
        uses = {(('lookup', None) if query else ('retain', target))
                for (ref, _), (_, query, _, _, target) in results if ref == tx}
        if len(uses) != 1 or any(k[0] != tx for k, _ in results):
            return None
        (action, obj), = uses
    elif results:
        return None
    return tx, client, dst, action, obj


def authorized(chain, owner, principal, leaf, approval, use):
    parent = None
    seen = {owner}
    ids = set()
    for edge in chain:
        if (edge['issuer'] != owner or edge['holder'] in seen or edge['id'] in ids
                or edge['parent'] != (parent['id'] if parent else None)
                or edge['start_ns'] > approval):
            return False
        if parent and (edge['start_ns'] < parent['start_ns'] or edge['end_ns'] > parent['end_ns']
                       or not set(edge['uses']) <= set(parent['uses'])
                       or ('retain' in edge['uses'] and edge['object_id'] != parent['object_id'])):
            return False
        ids.add(edge['id'])
        owner = edge['holder']
        seen.add(owner)
        parent = edge
    action, obj = use
    return (owner == principal and parent['id'] == leaf and action in parent['uses']
            and (action != 'retain' or obj == parent['object_id']))


def signature(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'))


class DelegatedCohort(joint.Cohort):
    """One clock, immutable identities, monotone revocations and no label input."""

    def __init__(self, keys, sources, policy):
        super().__init__(keys, sources)
        require(named(policy.authority, policy.inventory)
                and distinct_sources([*sources, policy.authority, policy.inventory])
                and natural(policy.max_age_ns) and policy.max_age_ns, 'invalid control sources')
        self.policy = policy
        self.sources = sources
        self.enrolled = set(sources) | {policy.authority, policy.inventory}
        self.frames = defaultdict(dict)
        self.claims = defaultdict(dict)
        self.invalid = {}

    def events(self, batch):
        for arrived, line in batch:
            event = envelope(line, self.enrolled)
            if event['source_id'] in self.sources:
                yield from joint.events([(arrived, line)], self.sources)
            else:
                yield binding(event['body'], task_bound=True), control(event, arrived, self.policy)

    def _record(self, key, item, tick):
        if not isinstance(item, Control):
            return super()._record(key, item, tick)
        ref, b = item.evidence_id, item.body
        require(key in self.observers and self.last <= item.available_ns < tick
                and ref not in self.seen and self.counts[key] < MAX_OBSERVATIONS, 'invalid control')
        self.seen.add(ref)
        self.counts[key] += 1
        kind = b['kind']
        if kind in ('retire', 'revoke'):
            self.invalid.setdefault((kind, b['id']), ref)
            return
        self.ledger.supplement(key, item)
        op = (key, b['operation_id'], b['operation_version'])
        previous = self.frames[op].get(kind)
        if previous is None or b['asof_ns'] > previous.body['asof_ns']:
            self.frames[op][kind] = item
        # A late positive contradiction still matters. Refreshes can change
        # the cut, never the identity, the transaction or the grant terms.
        body = {k:v for k,v in b.items() if k != 'asof_ns'}
        self.claims[kind, op].setdefault(signature(body), ref)
        self.claims['leaf', b['leaf']].setdefault(op, ref)
        # A partial control can disprove exclusivity before its task has any
        # primary observations. A process instance is local to one epoch.
        self.claims['root', b['root']].setdefault(op, ref)
        self.claims['origin', op].setdefault(b['root'], ref)
        if kind == USE:
            self.claims['process', key[:3], b['process']].setdefault(op, ref)
            call = (b['process'], b['tx'], b['client'], b['endpoint'], b['observed_ns'])
            self.claims['usage', op].setdefault(call, ref)
        asset = (key[3], b['endpoint'], b['owner'], b['generation'])
        self.claims['generation', b['generation']].setdefault(asset, ref)
        if kind == GRANT:
            for e in b['chain']:
                self.claims['edge', e['id']].setdefault((asset, signature(e)), ref)
                self.claims['role', e['id']].setdefault(e is b['chain'][-1], ref)

    def _conflicts(self, key):
        observer = self.observers[key]
        frames = observer.services.latest
        runtime = frames[RUNTIME]
        (root, (process, _, _)), = runtime.frame.rows
        op = key, runtime.work_token, runtime.execution_version
        for index in (('root', root), ('process', key[:3], process)):
            for owner, ref in self.claims.get(index, {}).items():
                if owner != op:
                    yield ref
        for origin, ref in self.claims.get(('origin', op), {}).items():
            if origin != root:
                yield ref
        # A permission is not proof of actual use. A positive inventory
        # report must agree with the recorded invocation even in an incident.
        calls = dict(frames[REQUEST].frame.rows)
        earliest = observer.register.latest.start_ns
        latest = min((used for _, (used, *_) in frames[SECONDARY_RESULTS].frame.rows),
                     default=runtime.start_ns)
        uses = self.claims.get(('usage', op), {})
        for (proc, tx, src, dst, when), ref in uses.items():
            if (len(uses) > 1 or proc != process or set(calls) != {tx}
                    or calls[tx][:2] != (src, dst) or not earliest <= when <= latest):
                yield ref

    def _row(self, key, tick):
        result = super()._row(key, tick)
        result['observer_profile'] = PROFILE
        return result

    def _check_execution(self, key, tick, result):
        # Check the measured execution itself, even without a grant on this
        # task. The serving-command profile has already applied its own veto.
        if len(result['phases']) == 1:
            foreign = set(self._conflicts(key))
            if foreign:
                result = joint.decision(key, tick, 'conflicting_delegation',
                                        refs=foreign.union(result['evidence_ids']))
        return result

    def _finalize(self, key, tick, observer, row):
        base = super()._finalize(key, tick, observer, row)
        if base['phases'] != ['q0']:
            return base
        refs = set(base['evidence_ids'])
        def uncertain(reason):
            return joint.decision(key, tick, reason, refs=refs)
        claim = row.get('operation_binding') or {}
        if row.get('lineage_status') != 'ordered' or claim.get('status') != 'verified':
            return uncertain('unverified_order')
        op = key, claim['operation_id'], claim['operation_version']
        pair = self.frames[op]
        refs.update(x.evidence_id for x in pair.values())
        if len(pair) != 2:
            return uncertain('missing_delegation_evidence')
        grant, observed = pair[GRANT].body, pair[USE].body
        chain = grant['chain']
        index = [(kind, op) for kind in (GRANT, USE)]
        index += [('leaf', grant['leaf']), ('generation', grant['generation'])]
        index += [(k, e['id']) for k in ('edge', 'role') for e in chain]
        collisions = [self.claims[k] for k in index if len(self.claims[k]) > 1]
        if collisions:
            refs.update(r for c in collisions for r in c.values())
            return uncertain('conflicting_delegation')
        withdrawn = [('retire', grant['generation'])] + [('revoke', e['id']) for e in chain]
        if any(k in self.invalid for k in withdrawn):
            refs.update(self.invalid[k] for k in withdrawn if k in self.invalid)
            return uncertain('withdrawn_delegation')
        cut = row['service_cut_ns']
        expiration = min(base['valid_until_ns'], chain[-1]['end_ns'],
                         *(x.body['asof_ns'] + self.policy.max_age_ns for x in pair.values()))
        if (expiration <= tick or any(x.body['asof_ns'] < cut for x in pair.values())
                or not claim['asof_ns'] <= observed['observed_ns'] <= cut):
            return uncertain('outdated_delegation')
        frames = observer.services.latest
        # A binding first established after the recorded downstream use
        # cannot establish who exercised the permission for that use.
        if any(used_ns < observed['observed_ns']
               for _, (used_ns, *_) in frames[SECONDARY_RESULTS].frame.rows):
            return uncertain('outdated_delegation')
        root, = dict(frames[DISPATCH].frame.rows)
        ticket, approval = dict(frames[ORDERS].frame.rows)[root]
        process = dict(frames[RUNTIME].frame.rows)[root][0]
        used = actual(frames, key[3])
        if (used is None or any(grant[f] != observed[f] for f in LINK)
                or (grant['root'], grant['ticket'], observed['process']) != (root, ticket, process)
                or (observed['tx'], observed['client'], grant['endpoint']) != used[:3]):
            return uncertain('unmatched_resource_use')
        if not authorized(chain, grant['owner'], grant['principal'], grant['leaf'], approval, used[3:]):
            return uncertain('outside_delegation')
        base.update(reason='consistent_delegated_order', evidence_ids=sorted(refs), valid_until_ns=expiration)
        return base


def live(roster, sources, registration, policy):
    grids = roster_index(roster, task_bound=True)
    guard = DelegatedCohort(grids, sources, policy)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, control_sha, policy):
    """Match the pinned observation archive and an independently pinned sidecar."""
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(Path(folder)/'delegation.json', control_sha))
    require(isinstance(doc, dict) and set(doc) == {'profile', 'archive_sha256', 'receipts'}
            and doc['profile'] == PROFILE and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid delegation archive')
    guard = DelegatedCohort(grids, sources, policy)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and set(entry) == {'available_ns', 'event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in (policy.authority, policy.inventory),
                'invalid control receipt')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
