"""Bind a received task context to a separately registered operation on the same clock.

Fingerprints check equality within trusted streams. They cannot authenticate a
sender or establish that a shared upstream assertion is true.
"""
from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
import json

from .evaluate import binding, names, natural, require
from .relation import KINDS, PHASES


OPERATION = 'task_operation_registration'
EXECUTION = 'task_current_execution'


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def context_digest(key, token, version, fingerprints):
    return digest(['task-context/1', key, token, version, sorted(fingerprints)])


def unclassified_digest(key, token, version):
    return digest(['task-without-purpose-source/1', key, token, version])


def register_unclassified(identity, token, version, start):
    """Deliberately distinct from a missing or stripped context on a normal job."""
    key = binding(identity, task_bound=True)
    body = dict(identity, source_id='owner', kind=OPERATION, asof_ns=start, operation_id=token,
                operation_version=version, context_sha256=unclassified_digest(key, token, version))
    Registration.parse(body)
    return dict(evidence_id=digest([token, OPERATION]), source_id='owner', body=body)


def make_registration(identity, token, version, start, events):
    """Call at the owner on original assertions, before sending through the dispatcher."""
    key = binding(identity, task_bound=True)
    facts = [e for e in events if e['body']['kind'] in KINDS]
    require(facts and names([e['evidence_id'] for e in facts]) and
            all(binding(e['body'], task_bound=True) == key and e['source_id'] == e['body']['source_id']
                and e['body']['asof_ns'] == start for e in facts), 'invalid original context')
    value = context_digest(key, token, version, [digest([e['evidence_id'], e['body']]) for e in facts])
    body = dict(identity, source_id='owner', kind=OPERATION, asof_ns=start, operation_id=token,
                operation_version=version, context_sha256=value)
    Registration.parse(body)
    return dict(evidence_id=digest([token, OPERATION]), source_id='owner', body=body)


@dataclass(frozen=True)
class Registration:
    token: str
    version: int
    context: str

    @classmethod
    def parse(cls, body):
        require(isinstance(body, dict) and set(body) == {
            'kind', 'source_id', 'binding', 'task_id', 'asof_ns', 'operation_id', 'operation_version',
            'context_sha256'} and body['kind'] == OPERATION and natural(body['asof_ns'])
            and names([body['operation_id']]) and names([body['source_id']])
            and natural(body['operation_version']) and body['operation_version'] > 0
            and valid_digest(body['context_sha256']), 'invalid operation registration')
        return cls(body['operation_id'], body['operation_version'], body['context_sha256'])

    def claim(self, stamp, ref):
        return dict(operation_id=self.token, operation_version=self.version, context_sha256=self.context,
                    asof_ns=stamp, evidence_id=ref)


def valid_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def issuer(sources):
    ids = [name for name, p in sources.items() if OPERATION in p['kinds']]
    require(not ids or len(ids) == 1 and len(sources[ids[0]]['kinds']) == 1,
            'operation registration requires a single isolated issuer')
    return ids[0] if ids else None


def execution_issuer(sources):
    ids = [name for name, p in sources.items() if EXECUTION in p['kinds']]
    require(not ids or len(ids) == 1 and len(sources[ids[0]]['kinds']) == 1 and issuer(sources),
            'serial execution requires isolated owner and service issuers')
    return ids[0] if ids else None


class SerialExecution:
    """Optional one-at-a-time contract. The service reports its own running token.

    Keep the complete received prefix, including expired and late assertions.
    No old assertion may support a new version. A missing, contradictory or
    unaccounted assertion in the chain blocks the serial interpretation.
    """

    def __init__(self):
        self.facts = {}
        self.receipts = {}
        self.earliest = {}
        self.conflicts = set()

    def receive(self, event):
        if event.kind in KINDS:
            self.facts.setdefault(event.start_ns, []).append(event)
        elif event.kind == EXECUTION:
            version = event.execution_version
            previous = self.receipts.get(version)
            if version not in self.earliest or self.earliest[version].start_ns > event.start_ns:
                self.earliest[version] = event
            if previous and event.work_token != previous.work_token:
                self.conflicts.update([previous.evidence_id, event.evidence_id])
            if previous is None or event.start_ns > previous.start_ns:
                self.receipts[version] = event

    def current(self, register, tick):
        latest = register.latest
        if not latest or register.conflicts or tick >= latest.end_ns:
            return None, None  # OperationRegister supplies the exact reason.
        n = latest.registration.version
        if len(register.versions) != n:
            return 'incomplete_serial_history', None
        if self.conflicts or any(v > n for v in self.receipts):
            return 'conflicting_execution', None
        if len(self.facts) != (0 if register.unclassified else n):
            return 'unaccounted_context', None
        for version in register.versions:
            item = register.by_version[version]
            reg = item.registration
            facts = self.facts.get(item.start_ns, ())
            if not register.matches_context(item, facts):
                return 'context_mismatch', None
            receipt = self.receipts.get(version)
            if receipt and (receipt.work_token != reg.token or self.earliest[version].start_ns < item.start_ns
                            or version < n and receipt.start_ns >= register.by_version[version+1].start_ns):
                return 'conflicting_execution', None
        if not receipt:
            return 'missing_execution', None
        if tick >= receipt.end_ns:
            return 'expired_execution', None
        return 'current', receipt

    def enforce(self, row, status, receipt):
        if row['task_applicability'] == 'closed':
            return
        claim = row['operation_binding']
        if status is None:
            return
        if status == 'current':
            ref = receipt.evidence_id
            for key in ('context_only_evidence_ids', 'evidence_ids'):
                row[key] = sorted(set(row[key]) | {ref})
            row['execution_evidence_id'] = ref
            if row['valid_until_ns'] is not None:
                row['valid_until_ns'] = min(row['valid_until_ns'], receipt.end_ns)
        else:
            claim['status'] = status
            row.update(phases=list(PHASES), context_only_phases=list(PHASES), reason=status,
                       valid_until_ns=None, work_evidence_used=False)
            row['evidence_ids'] = sorted(set(row['evidence_ids']) | self.conflicts |
                                         {r.evidence_id for r in self.receipts.values()} |
                                         {r.evidence_id for r in self.earliest.values()} |
                                         {w.evidence_id for group in self.facts.values() for w in group})


def verified(row):
    claim = row.get('operation_binding')
    return (isinstance(claim, dict) and claim.get('status') == 'verified'
            and names([claim.get('operation_id')]) and natural(claim.get('operation_version'))
            and claim['operation_version'] > 0 and valid_digest(claim.get('context_sha256'))
            and natural(claim.get('asof_ns')) and natural(row.get('tick_ns'))
            and claim['asof_ns'] < row['tick_ns']
            and claim.get('evidence_id') in row['context_only_evidence_ids'])


class OperationRegister:
    """One immutable registration per version. Arrival order does not select the winner."""

    def __init__(self, key, *, unclassified=False):
        self.key = key
        self.unclassified = unclassified
        self.latest = None
        self.by_version = {}
        self.versions = []
        self.tokens = {}
        self.conflicts = set()

    def receive(self, event):
        record = event.registration
        prior = self.by_version.get(record.version)
        if prior is not None:
            if (prior.start_ns, prior.registration) != (event.start_ns, record):
                self.conflicts.update([event.evidence_id, prior.evidence_id])
            return
        reused = self.tokens.get(record.token)
        if reused:
            self.conflicts.update([event.evidence_id, reused])
        self.tokens[record.token] = event.evidence_id
        position = bisect_left(self.versions, record.version)
        for version in self.versions[max(0, position - 1):position + 1]:
            observation = self.by_version[version]
            if ((version < record.version and observation.start_ns >= event.start_ns)
                    or (version > record.version and observation.start_ns <= event.start_ns)):
                self.conflicts.update([event.evidence_id, observation.evidence_id])
                break
        self.versions.insert(position, record.version)
        self.by_version[record.version] = event
        if self.latest is None or record.version > self.latest.registration.version:
            self.latest = event

    def matches_context(self, item, facts):
        record = item.registration
        if self.unclassified:
            return not facts and record.context == unclassified_digest(self.key, record.token, record.version)
        return (bool(facts) and all(w.start_ns == item.start_ns and w.work_token in (None,record.token)
                                   for w in facts)
                and context_digest(self.key, record.token, record.version,
                                   [w.fingerprint for w in facts]) == record.context)

    def _status(self, row, facts, tokens, allow_empty_queue=False):
        if self.latest is None:
            return 'missing_registration'
        if self.conflicts:
            return 'conflicting_registration'
        if row['tick_ns'] >= self.latest.end_ns:
            return 'expired_registration'
        record = self.latest.registration
        if any(w.work_token is not None and w.work_token != record.token for w in facts):
            return 'operation_mismatch'
        if not self.matches_context(self.latest, facts):
            return 'context_mismatch'
        if row['snapshot_ns'] is not None:
            if row['snapshot_ns'] < self.latest.start_ns or (
                    not allow_empty_queue and not any(record.token in ids for ids in tokens.values())):
                return 'operation_mismatch'
        elif row['queue_status'] in ('conflicting_census', 'work_views_disagree', 'work_source_invalid'):
            return 'work_conflict'
        return 'verified'

    def check(self, row, active, tokens, *, allow_empty_queue=False):
        row['unbound'] = {k: row[k] for k in ('phases', 'evidence_ids', 'valid_until_ns', 'reason')}
        if row['task_applicability'] == 'closed':
            row['operation_binding'] = dict(status='closed')
            return
        facts = [w for w in active if w.kind in KINDS]
        status = self._status(row, facts, tokens, allow_empty_queue)
        claim = dict(status=status)
        extra = set(self.conflicts)
        if self.latest is not None:
            claim.update(self.latest.registration.claim(self.latest.start_ns, self.latest.evidence_id))
            extra.add(self.latest.evidence_id)
        row['operation_binding'] = claim
        for field in ('context_only_evidence_ids', 'evidence_ids'):
            row[field] = sorted(extra.union(row[field], (w.evidence_id for w in facts)))
        if status != 'verified':
            row.update(phases=list(PHASES), context_only_phases=list(PHASES), reason=status,
                       valid_until_ns=None, work_evidence_used=False)
        elif row['valid_until_ns'] is not None:
            ends = [row['valid_until_ns'], self.latest.end_ns, *(w.end_ns for w in facts)]
            row['valid_until_ns'] = min(ends)
