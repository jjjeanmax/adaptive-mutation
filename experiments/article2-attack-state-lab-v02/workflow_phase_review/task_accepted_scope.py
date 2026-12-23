"""An optional veto on routine attribution. Evidence is received before the cut.

An organization enrolls dedicated feeds for the dispatch index, acceptance
and current receiver read. All times are on the trusted registration clock.
Only the issuer can establish that a transfer identifier is never reused.
"""
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from . import task_commitment as cm
from . import task_cohort as joint
from .evaluate import binding, natural, parse, pinned, require, roster_index
from .task_acceptance import INDEX, RECEIPT, LOOKUP, qualify
from .task_delegation import named, signature
from .task_intake import ACTIONS, Record
from .task_replay import distinct_sources, observation_archive
from .task_service import SECONDARY_RESULTS
from .task_stream import MAX_OBSERVATIONS, envelope


PROFILE = 'Lab02-receiver-acceptance/1'
BOUND_PROFILE = 'Lab02-receiver-acceptance/2'
TYPES = (INDEX, RECEIPT, LOOKUP)
COMMON = {'binding', 'task_id', 'kind', 'operation_id', 'operation_version',
          'asof_ns', 'end_ns', 'line', 'ticket', 'transfer', 'revision', *cm.IDENTITY}


@dataclass(frozen=True)
class Policy:
    commitment: cm.Policy
    index: str
    acceptance: str
    reread: str
    bind_transfer: bool = False

    @property
    def profile(self):
        require(type(self.bind_transfer) is bool, 'invalid transfer policy')
        return BOUND_PROFILE if self.bind_transfer else PROFILE


class AcceptedScope(cm.Commitments):
    """One immutable transfer per attempt. New assignments require fresh attempts."""

    def __init__(self, keys, sources, policy):
        require(isinstance(policy, Policy), 'missing acceptance policy')
        super().__init__(keys, sources, policy.commitment)
        self.profile = policy.profile
        ids = (policy.index, policy.acceptance, policy.reread)
        require(named(*ids) and distinct_sources([*self.enrolled, *ids]),
                'invalid acceptance enrollment')
        self.feeds = dict(zip(ids, TYPES))
        self.enrolled.update(ids)
        self.transfers = defaultdict(dict)
        # A booking can be missing on one lane. Its other authenticated
        # messages still signal that the same line is claimed elsewhere.
        self.line_claims = defaultdict(dict)
        self.receipts = defaultdict(list)

    def events(self, batch):
        for arrived, line in batch:
            event = envelope(line, self.enrolled)
            src = event['source_id']
            if self.profile == BOUND_PROFILE and src == self.policy.beneficiary:
                # The beneficiary must have named this transfer independently,
                # in the original reservation. Never fill it from later receipts.
                b = event['body']
                require(named(b.get('transfer')) and natural(b.get('revision'))
                        and b['revision'] > 0, 'invalid reserved transfer')
                base = {k:v for k,v in b.items() if k not in ('transfer','revision')}
                cm.reservation(dict(event, body=base), arrived)
                yield binding(b, task_bound=True), Record(arrived, event['evidence_id'], b)
                continue
            if src not in self.feeds:
                yield from super().events([(arrived, line)])
                continue
            b = event['body']
            key = binding(b, task_bound=True)
            kind = self.feeds[src]
            fields = COMMON if kind == INDEX else COMMON | {'target','active'}
            require(b.keys() == fields and b['kind'] == kind
                    and named(*(b[f] for f in (*cm.IDENTITY,'operation_id','line','ticket','transfer')))
                    and natural(b['operation_version']) and b['operation_version']
                    and natural(b['revision']) and b['revision']
                    and natural(b['asof_ns']) and natural(b['end_ns']) and natural(arrived)
                    and b['asof_ns'] <= arrived and b['asof_ns'] < b['end_ns']
                    and (kind == INDEX or (named(b['target']) and type(b['active']) is bool)),
                    'invalid acceptance record')
            yield key, Record(arrived, event['evidence_id'], b)

    def _record(self, key, item, tick):
        if not isinstance(item, Record) or item.body['kind'] not in TYPES:
            super()._record(key, item, tick)
            if (self.profile == BOUND_PROFILE and isinstance(item, Record)
                    and item.body['kind'] in (cm.RESERVE, cm.WITHDRAW)):
                b = item.body
                op = (*key, b['operation_id'], str(b['operation_version']))
                self.transfers[b['transfer']].setdefault(op, item.evidence_id)
            return
        ref, b = item.evidence_id, item.body
        require(key in self.observers and self.last <= item.available_ns < tick
                and ref not in self.seen and self.counts[key] < MAX_OBSERVATIONS,
                'invalid acceptance prefix')
        self.seen.add(ref)
        self.counts[key] += 1
        self.ledger.supplement(key, item)
        op = (*key, b['operation_id'], str(b['operation_version']))
        self.line_claims[b['line']].setdefault(op, ref)
        self.transfers[b['transfer']].setdefault(op, ref)
        self.receipts[op].append(item)
        for field in ('root','job','process','tx'):
            scope = () if field == 'root' else key[:3]
            self.claims[scope, field, b[field]].setdefault(op, ref)

    def _row(self, key, tick):
        result = super()._row(key, tick)
        result['observer_profile'] = self.profile
        return result

    def _finalize(self, key, tick, observer, row):
        result = super()._finalize(key, tick, observer, row)
        if result['phases'] != ['q0']:
            return result
        claim = row['operation_binding']
        op = (*key, claim['operation_id'], str(claim['operation_version']))
        reservation = self.by_operation[op,cm.RESERVE][result['reservation_ref']].body
        refs = set(result['evidence_ids'])
        events = self.receipts.get(op, ())
        refs.update(item.evidence_id for item in events)

        def unknown(reason):
            return joint.decision(key, tick, reason, ('q0',ACTIONS[reservation['action']]), refs=refs)

        # Book.at already checked reservations and withdrawals on this line.
        # Check the other three feeds even for neighbours without a due tick.
        owners = self.line_claims.get(reservation['line'], {})
        if set(owners) - {op}:
            refs.update(owners.values())
            return unknown('shared_receipt_line')

        if self.profile == BOUND_PROFILE:
            owners = self.transfers[reservation['transfer']]
            if set(owners) != {op}:
                refs.update(owners.values())
                return unknown('shared_transfer')
            if any(item.body[f] != reservation[f] for item in events
                   for f in ('transfer','revision')):
                return unknown('different_reserved_transfer')

        prefix = []
        expires = result['valid_until_ns']
        latest = None
        issued = {}
        # Equal registration stamps do not imply a causal order. Never let
        # the lexical order of evidence IDs select the usable refresh.
        read_times = [item.available_ns for item in events if item.body['kind'] == LOOKUP]
        if len(set(read_times)) != len(read_times):
            return unknown('simultaneous_receiver_reads')
        for item in events:
            b = item.body
            claims = self.transfers[b['transfer']]
            if len(claims) != 1:
                refs.update(claims.values())
                return unknown('shared_transfer')
            if any(b[f] != reservation[f] for f in (*cm.IDENTITY,'line','ticket')):
                return unknown('different_transfer_scope')
            kind = b['kind']
            doc = dict(attempt=list(op), transfer=b['transfer'], revision=b['revision'])
            if kind != INDEX:
                doc.update(active=b['active'],unit=b['target'])
            current = (item.available_ns,kind,doc)
            limit = min(b['end_ns'], b['asof_ns'] + self.policy.max_age_ns)
            if kind == LOOKUP:
                # A revocation or contradiction cannot be hidden by a later positive.
                if (not b['active'] or b['target'] != reservation['target']
                        or (latest and (latest[0][2] != doc or latest[1] >= b['asof_ns']))):
                    return unknown('disputed_receiver_read')
                latest = (current,b['asof_ns'],limit)
            else:
                prefix.append(current)
                issued[kind] = b['asof_ns']
                expires = min(expires,limit)
        if latest:
            if latest[1] < row['service_cut_ns'] or any(e[0] >= latest[1] for e in prefix):
                return unknown('read_before_service_or_receipts')
            prefix.append(latest[0])
            expires = min(expires, latest[2])
        if (INDEX in issued and RECEIPT in issued and issued[INDEX] > issued[RECEIPT]):
            return unknown('reversed_acceptance')
        finding = qualify(list(op), [reservation['target']], prefix,
                          at=tick,max_age=self.policy.max_age_ns)
        if finding.unit is None:
            return unknown('acceptance_' + finding.status)
        if self.profile == BOUND_PROFILE:
            frames = observer.services.latest
            sent = frames[cm.DISPATCH].frame.rows[0][1][1]
            if not sent <= issued[INDEX] < issued[RECEIPT]:
                return unknown('unproven_transfer_order')
            uses = frames[SECONDARY_RESULTS].frame.rows
            if any(issued[RECEIPT] >= use[0] for _, use in uses):
                return unknown('acceptance_not_before_use')
        if tick >= expires:
            return unknown('expired_acceptance')
        result.update(valid_until_ns=min(expires,finding.valid_until), evidence_ids=sorted(refs),
                      acceptance_status=finding.status)
        return result


def live(roster, sources, registration, policy):
    grids = roster_index(roster, task_bound=True)
    guard = AcceptedScope(grids, sources, policy)
    yield from joint.stream(grids, guard, registration, guard.events)


def replay(folder, manifest_sha, scope_sha, policy):
    grids, sources, stored, _, measured = observation_archive(folder, manifest_sha)
    require(measured, 'requires observation input /3')
    doc = parse(pinned(Path(folder)/'acceptance.json', scope_sha))
    require(isinstance(doc, dict) and doc.keys() == {'profile','archive_sha256','receipts'}
            and isinstance(policy, Policy) and doc['profile'] == policy.profile
            and doc['archive_sha256'] == manifest_sha
            and isinstance(doc['receipts'], list), 'invalid acceptance archive')
    guard = AcceptedScope(grids, sources, policy)
    records = [(k, obs) for k, items in stored.items() for obs in items]
    side = guard.enrolled - set(sources)
    for entry in doc['receipts']:
        require(isinstance(entry, dict) and entry.keys() == {'available_ns','event'}
                and isinstance(entry['event'], dict)
                and entry['event'].get('source_id') in side, 'invalid acceptance receipt')
        records.extend(guard.events([(entry['available_ns'], signature(entry['event']))]))
    records.sort(key=lambda pair: pair[1].available_ns)
    pos = 0
    for tick, due in joint.schedule(grids):
        start = pos
        while pos < len(records) and records[pos][1].available_ns < tick:
            pos += 1
        yield from guard.cut(tick, due, records[start:pos])
