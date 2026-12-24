"""Passive destination check with an instruction registered before dispatch.

Only the enrollment, invocation root and ticket must be allocated in advance.
The service determines the mechanism. Neither a destination mismatch nor a
missing instruction establishes an incident.
"""
from collections import defaultdict
from pathlib import Path

from . import task_cohort as joint, task_intake as ti
from .evaluate import anchored, binding, natural, parse, pinned, require, roster_index
from .task_assignment import verified
from .task_delegation import actual, named, signature
from .task_lineage import DISPATCH, ORDERS, RUNTIME
from .task_replay import distinct_sources, observation_archive
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-prior-destination/1'
WITHDRAWN = 'instruction_withdrawn'
IDENTITY = {'binding', 'task_id', 'root', 'ticket', 'kind', 'asof_ns'}
INSTRUCTION = IDENTITY | {'endpoint', 'target', 'end_ns'}


def read_order(event, at):
    b = event['body']
    kind = b.get('kind')
    require(natural(at) and kind in (ti.REQUEST, WITHDRAWN)
            and set(b) == (INSTRUCTION if kind == ti.REQUEST else IDENTITY)
            and named(b['root'], b['ticket'])
            and natural(b['asof_ns']) and b['asof_ns'] <= at, 'invalid prior record')
    if kind == ti.REQUEST:
        require(named(b['endpoint'], b['target']) and natural(b['end_ns'])
                and b['end_ns'] > b['asof_ns'], 'invalid destination')
    return ti.Record(at, event['evidence_id'], b)


class Instructions(joint.Cohort):
    """Single-use roots and tickets, shared across every task on one clock."""

    def __init__(self, keys, sources, policy):
        super().__init__(keys, sources)
        require(named(policy.initiator, policy.receiver)
                and distinct_sources([*sources, policy.initiator, policy.receiver])
                and natural(policy.max_age_ns) and policy.max_age_ns > 0, 'invalid policy')
        self.policy = policy
        self.sources = sources
        self.enrolled = set(sources) | {policy.initiator, policy.receiver}
        self.by_root = defaultdict(dict)
        self.by_ticket = defaultdict(set)
        self.approved_roots = defaultdict(dict)
        self.destinations = defaultdict(dict)

    def events(self, batch):
        for at, line in batch:
            event = envelope(line, self.enrolled)
            source = event['source_id']
            if source in self.sources:
                yield from joint.events([(at, line)], self.sources)
            else:
                key = binding(event['body'], task_bound=True)
                record = (read_order(event, at) if source == self.policy.initiator
                          else ti.read(event, at, self.policy))
                yield key, record

    def _record(self, key, item, tick):
        if not isinstance(item, ti.Record):
            super()._record(key, item, tick)
            if item.kind == ORDERS:
                # Even a partial ledger can show reuse of a single-use ticket.
                for root, (ticket, _) in item.frame.rows:
                    self.approved_roots[ticket].setdefault(root, item.evidence_id)
            return
        ref, b = item.evidence_id, item.body
        require(key in self.observers and self.last <= item.available_ns < tick
                and ref not in self.seen and self.counts[key] < MAX_OBSERVATIONS,
                'invalid instruction registration')
        self.seen.add(ref)
        self.counts[key] += 1
        if b['kind'] == ti.DESTINATION:
            self.ledger.supplement(key, item)
            op = key, b['operation_id'], b['operation_version']
            self.destinations[op][ref] = item
        else:
            self.by_root[b['root']][ref] = (key, item)
            self.by_ticket[b['ticket']].add(ref)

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
        mechanism = ti.ACTIONS.get(action)
        if not mechanism or result['phases'][0] not in ('q0', mechanism):
            return joint.decision(key, tick, 'unresolved_mechanism', refs=refs)

        def uncertain(reason):
            return joint.decision(key, tick, reason, ('q0', mechanism), refs=refs)

        root, (job, sent, _) = frames[DISPATCH].frame.rows[0]
        proc = dict(frames[RUNTIME].frame.rows)[root][0]
        claim = row['operation_binding']
        op = key, claim['operation_id'], claim['operation_version']
        orders = self.by_root.get(root, {})
        receipts = self.destinations.get(op, {})
        refs.update(orders)
        refs.update(receipts)
        if any(o.body['kind'] == WITHDRAWN for _, o in orders.values()):
            return uncertain('withdrawn_destination')
        if len(orders) != 1 or len(receipts) != 1:
            return uncertain('missing_or_duplicate_record')
        owner, original = next(iter(orders.values()))
        order = original.body
        ticket_claims = self.by_ticket[order['ticket']]
        conflicts = {ref for other, ref in self.approved_roots[order['ticket']].items()
                     if other != root}
        if len(ticket_claims) != 1 or conflicts:
            refs.update(ticket_claims)
            refs.update(conflicts)
            return uncertain('disputed_ticket')
        dest = next(iter(receipts.values())).body
        measured = dict(root=root, job=job, process=proc, tx=tx, client=client, endpoint=endpoint)
        if (owner != key or order['endpoint'] != endpoint
                or any(dest[k] != v for k, v in measured.items())):
            return uncertain('foreign_destination_record')
        expires = min(result['valid_until_ns'], order['end_ns'],
                      *(b['asof_ns'] + self.policy.max_age_ns for b in (order, dest)))
        if not (original.available_ns < sent and row['service_cut_ns'] <= dest['asof_ns']
                and tick < expires):
            return uncertain('destination_outside_window')
        if saved is not None and saved != dest['target']:
            return uncertain('unconfirmed_destination')
        routine = result['phases'] == ['q0']
        if routine and dict(frames[ORDERS].frame.rows)[root][0] != order['ticket']:
            return uncertain('different_ticket')
        if routine != (order['target'] == dest['target']):
            return uncertain('destination_disagreement')
        result.update(evidence_ids=sorted(refs), valid_until_ns=expires, destination_consistent=True)
        return result


def live(roster, sources, registration, policy):
    grids = roster_index(roster, task_bound=True)
    guard = Instructions(grids, sources, policy)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, scope_sha, policy):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(anchored(Path(folder).resolve(), 'instructions.json'), scope_sha))
    require(isinstance(doc, dict) and set(doc) == {'profile', 'archive_sha256', 'receipts'}
            and doc['profile'] == PROFILE and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid prior instruction archive')
    guard = Instructions(grids, sources, policy)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and set(entry) == {'available_ns', 'event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in (policy.initiator, policy.receiver),
                'invalid supplementary observation')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
