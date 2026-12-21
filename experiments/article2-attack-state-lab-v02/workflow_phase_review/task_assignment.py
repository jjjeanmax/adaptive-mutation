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


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def context_digest(key, token, version, fingerprints):
    return digest(['task-context/1', key, token, version, sorted(fingerprints)])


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

    def __init__(self, key):
        self.key = key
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

    def _status(self, row, facts, tokens):
        if self.latest is None:
            return 'missing_registration'
        if self.conflicts:
            return 'conflicting_registration'
        if row['tick_ns'] >= self.latest.end_ns:
            return 'expired_registration'
        record = self.latest.registration
        if any(w.work_token is not None and w.work_token != record.token for w in facts):
            return 'operation_mismatch'
        if (not facts or any(w.start_ns != self.latest.start_ns for w in facts)
                or context_digest(self.key, record.token, record.version,
                                  [w.fingerprint for w in facts]) != record.context):
            return 'context_mismatch'
        if row['snapshot_ns'] is not None:
            if row['snapshot_ns'] < self.latest.start_ns or not any(record.token in ids for ids in tokens.values()):
                return 'operation_mismatch'
        elif row['queue_status'] in ('conflicting_census', 'work_views_disagree', 'work_source_invalid'):
            return 'work_conflict'
        return 'verified'

    def check(self, row, active, tokens):
        row['unbound'] = {k: row[k] for k in ('phases', 'evidence_ids', 'valid_until_ns', 'reason')}
        if row['task_applicability'] == 'closed':
            row['operation_binding'] = dict(status='closed')
            return
        facts = [w for w in active if w.kind in KINDS]
        status = self._status(row, facts, tokens)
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
