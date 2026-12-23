"""Optional receiver commitment check on the shared, task-bound observer.

A reservation can veto a routine attribution. Neither a reservation nor its
absence clears a separately corroborated incident. Registration and provenance
of all sources must be established outside the observer.
"""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import task_cohort as joint
from .evaluate import binding, natural, parse, pinned, require, roster_index
from .task_assignment import verified
from .task_delegation import actual, named, signature
from .task_intake import ACTIONS, BOTH, DESTINATION, REQUEST, Record, read
from .task_lineage import DISPATCH, RUNTIME, ORDERS
from .task_replay import distinct_sources, observation_archive
from .task_reservation import Book, Entry
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-receiver-commitment/1'
RESERVE = 'recipient_reserved'
WITHDRAW = 'recipient_withdrawn'
IDENTITY = ('root', 'job', 'process', 'tx', 'client', 'endpoint')


@dataclass(frozen=True)
class Policy:
    initiator: str
    receiver: str
    beneficiary: str
    max_age_ns: int


def reservation(event, at):
    b = event['body']
    require(set(b) == BOTH | {'ticket', 'line', 'end_ns', 'action'}
            and type(b['action']) is str and b['action'] in ACTIONS
            and b['kind'] in (RESERVE, WITHDRAW)
            and named(*(b[f] for f in (*IDENTITY, 'ticket', 'line', 'target', 'operation_id')))
            and natural(b['operation_version']) and b['operation_version'] > 0
            and natural(at) and natural(b['asof_ns']) and natural(b['end_ns'])
            and b['asof_ns'] <= at and b['asof_ns'] < b['end_ns'], 'invalid reservation')
    return Record(at, event['evidence_id'], b)


class Commitments(joint.Cohort):
    def __init__(self, keys, sources, policy):
        super().__init__(keys, sources)
        require(isinstance(policy, Policy) and natural(policy.max_age_ns) and policy.max_age_ns
                and named(policy.initiator, policy.receiver, policy.beneficiary)
                and distinct_sources([*sources, policy.initiator, policy.receiver, policy.beneficiary]),
                'invalid receiver enrollment')
        self.policy = policy
        self.sources = sources
        self.enrolled = set(sources) | {policy.initiator, policy.receiver, policy.beneficiary}
        self.book = Book()
        self.by_operation = defaultdict(dict)
        self.claims = defaultdict(dict)

    def events(self, batch):
        for arrived, line in batch:
            event = envelope(line, self.enrolled)
            src = event['source_id']
            if src in self.sources:
                yield from joint.events([(arrived, line)], self.sources)
            else:
                key = binding(event['body'], task_bound=True)
                item = (reservation(event, arrived) if src == self.policy.beneficiary
                        else read(event, arrived, self.policy))
                yield key, item

    def _record(self, key, item, tick):
        if not isinstance(item, Record):
            return super()._record(key, item, tick)
        ref, b = item.evidence_id, item.body
        require(key in self.observers and self.last <= item.available_ns < tick
                and ref not in self.seen and self.counts[key] < MAX_OBSERVATIONS,
                'invalid side record')
        self.seen.add(ref)
        self.counts[key] += 1
        self.ledger.supplement(key, item)
        op = (*key, b['operation_id'], str(b['operation_version']))
        for field in ('root', 'job', 'process', 'tx'):
            scope = () if field == 'root' else key[:3]
            self.claims[scope, field, b[field]].setdefault(op, ref)
        if b['kind'] in (REQUEST, DESTINATION):
            self.by_operation[op, b['kind']][ref] = item
        else:
            self.by_operation[op, RESERVE][ref] = item
            self.book.add(Entry(op, b['line'], b['ticket'], b['target'], b['asof_ns'],
                                b['end_ns'], item.available_ns, ref, b['kind'] == WITHDRAW))

    def _row(self, key, tick):
        row = super()._row(key, tick)
        row['observer_profile'] = PROFILE
        return row

    def _finalize(self, key, tick, observer, row):
        result = super()._finalize(key, tick, observer, row)
        if result['phases'] != ['q0']:
            return result
        refs = set(result['evidence_ids'])
        if (row.get('lineage_status') != 'ordered' or not verified(row)
                or row.get('service_status') != 'matched'):
            return joint.decision(key, tick, 'unverified_assignment', refs=refs)
        frames = observer.services.latest
        usage = actual(frames, key[3])
        if not usage or usage[3] not in ACTIONS:
            return joint.decision(key, tick, 'unresolved_use', refs=refs)
        tx, client, endpoint, action, saved = usage
        claim = row['operation_binding']
        op = (*key, claim['operation_id'], str(claim['operation_version']))
        root, (job, sent, _) = frames[DISPATCH].frame.rows[0]
        proc = dict(frames[RUNTIME].frame.rows)[root][0]
        identity = dict(zip(IDENTITY, (root, job, proc, tx, client, endpoint)))
        for field in ('root', 'job', 'process', 'tx'):
            scope = () if field == 'root' else key[:3]
            owners = self.claims.get((scope, field, identity[field]), {})
            if set(owners) - {op}:
                refs.update(owners.values())
                return joint.decision(key, tick, 'conflicting_recipient_identity', refs=refs)
        original, destination, history = (self.by_operation.get((op, kind), {})
                                          for kind in (REQUEST, DESTINATION, RESERVE))
        refs.update(original)
        refs.update(destination)
        e, reason, more = self.book.at(op, tick, before=sent, max_age=self.policy.max_age_ns)
        refs.update(more)

        def unknown(why):
            return joint.decision(key, tick, why, ('q0', ACTIONS[action]), refs=refs)

        if e is None:
            return unknown(reason)
        if len(original) != 1 or len(destination) != 1:
            return unknown('missing_or_repeated_scope')
        request, observed = next(iter(original.values())), next(iter(destination.values()))
        order, dest = request.body, observed.body
        if any(b[f] != v for b in (order, dest, history[e.ref].body)
               for f, v in identity.items()):
            return unknown('different_attempt')
        limit = self.policy.max_age_ns
        expiry = min(result['valid_until_ns'], e.end, e.start + limit, order['end_ns'],
                     order['asof_ns'] + limit, dest['asof_ns'] + limit)
        if not (request.available_ns < sent and row['service_cut_ns'] <= dest['asof_ns']
                and tick < expiry):
            return unknown('scope_outside_window')
        ticket, _ = dict(frames[ORDERS].frame.rows)[root]
        if (ticket != order['ticket'] or ticket != e.ticket or order['action'] != action
                or history[e.ref].body['action'] != action
                or e.target != order['target'] or dest['target'] != e.target
                or (saved is not None and saved != e.target)):
            return unknown('disputed_commitment')
        result.update(evidence_ids=sorted(refs), valid_until_ns=expiry, reservation_ref=e.ref)
        return result


def live(roster, sources, registration, policy):
    grids = roster_index(roster, task_bound=True)
    guard = Commitments(grids, sources, policy)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, scope_sha, policy):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(Path(folder)/'commitments.json', scope_sha))
    require(isinstance(doc, dict) and set(doc) == {'profile', 'archive_sha256', 'receipts'}
            and doc['profile'] == PROFILE and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid reservation archive')
    guard = Commitments(grids, sources, policy)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and set(entry) == {'available_ns','event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in (policy.initiator, policy.receiver, policy.beneficiary),
                'invalid side receipt')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
