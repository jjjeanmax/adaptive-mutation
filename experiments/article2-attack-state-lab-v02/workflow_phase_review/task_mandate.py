"""An optional operational prerequisite for a routine task, never an incident label."""
from dataclasses import dataclass

from .evaluate import names, natural, require
from .relation import ACTIVE, PHASES
from .task_assignment import execution_issuer

GRANT = 'task_resource_grant'
CHECK = 'task_grant_lookup'
REVIEW = 'task_grant_review'
TYPES = {GRANT, CHECK}
REVOCABLE = TYPES | {REVIEW}
CODES = {'directory': 'A', 'file': 'B'}


def mandate_issuer(sources):
    ids = [sid for sid, spec in sources.items() if REVOCABLE.intersection(spec['kinds'])]
    require(not ids or (len(ids) == 1 and set(sources[ids[0]]['kinds']) in (TYPES, REVOCABLE)
                        and execution_issuer(sources)
                        and sum(p['kinds'] == ['task_queue_snapshot'] for p in sources.values()) == 1
                        and not any('task_active_operation_snapshot' in p['kinds'] for p in sources.values())),
            'mandate requires one isolated authority, serial execution and one queue')
    return ids[0] if ids else None


@dataclass(frozen=True)
class Scope:
    ticket: str
    version: int
    resource: str

    @classmethod
    def parse(cls, body):
        token = body.get('ticket')
        version = body.get('operation_version')
        kind = body.get('resource_kind')
        require(names([token]) and natural(version) and version > 0 and kind in ('directory', 'file')
                and (body['kind'] == GRANT or names([body.get('operation_id')])),
                'invalid scope or operation version')
        return cls(token, version, kind)


def compare_scope(grant, check, claim, tick):
    if grant is None or check is None:
        return 'missing_mandate'
    if (grant.scope != check.scope or grant.scope.version != claim['operation_version']
            or check.work_token != claim['operation_id']):
        return 'mandate_mismatch'
    if not (grant.available_ns < claim['asof_ns'] <= check.start_ns <= check.available_ns < tick):
        return 'mandate_order'
    if tick >= min(grant.end_ns, check.end_ns):
        return 'expired_mandate'
    return 'registered'


def review_status(check, review, snapshot, tick, *, since=None):
    """A positive review cannot cover a newer work observation."""
    if review is not None:
        if (review.scope != check.scope or review.work_token != check.work_token
                or not check.available_ns <= review.start_ns <= review.available_ns < tick):
            return 'review_mismatch'
        if review.revoked:
            return 'revoked_mandate'
        if tick >= review.end_ns:
            return 'expired_review'
    if snapshot is None or (review or check).start_ns < snapshot:
        return 'stale_scope_check'
    if since is not None and snapshot < since:
        return 'stale_scope_tick'
    return 'registered'


class Mandates:
    """Immutable versioned mandates under an explicit unique-ticket contract per task."""

    def __init__(self, *, revocable=False, renew_each_tick=False, report_withdrawal=False):
        require(revocable or not (renew_each_tick or report_withdrawal), 'missing review channel')
        self.revocable = revocable
        self.renew_each_tick = renew_each_tick
        self.report_withdrawal = report_withdrawal
        self.by_version = {}
        self.tickets = {}
        self.conflicts = set()

    def receive(self, fact):
        scope = fact.scope
        version = self.by_version.setdefault(scope.version, {})
        old = version.setdefault(fact.kind, fact)
        if old.evidence_id != fact.evidence_id:
            # Only a sequential positive review can be superseded. No reopening
            # after withdrawal, cross-task relabelling or overlapping replies.
            if (self.renew_each_tick and fact.kind == REVIEW and not old.revoked
                    and old.scope == scope and old.work_token == fact.work_token
                    and old.available_ns < fact.start_ns):
                version[REVIEW] = fact
            else:
                self.conflicts.update([fact.evidence_id, old.evidence_id])
        prior = self.tickets.setdefault(scope.ticket, fact)
        if prior.scope.version != scope.version:
            self.conflicts.update([fact.evidence_id, prior.evidence_id])

    def _record_withdrawal(self, row):
        """Report a fact about the registered ticket even when the work token has left the queue."""
        claim = row['operation_binding']
        if (self.conflicts or claim['status'] not in ('verified', 'operation_mismatch')
                or not row.get('execution_evidence_id')):
            return
        facts = self.by_version.get(claim['operation_version'], {})
        grant, check, review = (facts.get(k) for k in (GRANT, CHECK, REVIEW))
        tick = row['tick_ns']
        if (review is None or tick >= review.end_ns
                or compare_scope(grant, check, claim, tick) != 'registered'
                or review_status(check, review, None, tick) != 'revoked_mandate'):
            return
        refs = sorted([grant.evidence_id, check.evidence_id, review.evidence_id])
        row['withdrawal_notice'] = dict(operation_id=check.work_token, operation_version=check.scope.version,
                                        evidence_ids=refs, available_ns=review.available_ns)
        for field in ('context_only_evidence_ids', 'evidence_ids'):
            row[field] = sorted(set(row[field]).union(refs))

    def enforce(self, row, queue, *, previous_tick):
        if self.report_withdrawal and row['task_applicability'] != 'closed':
            self._record_withdrawal(row)
        if row['task_applicability'] == 'closed' or row['phases'] != ['q0']:
            return
        claim = row['operation_binding']
        current = self.by_version.get(claim['operation_version'], {})
        grant, check = current.get(GRANT), current.get(CHECK)
        ids = sorted(self.conflicts.union(w.evidence_id for w in current.values()))
        row.update(mandate_evidence_ids=ids, context_only_phases=list(PHASES),
                   evidence_ids=sorted(set(row['evidence_ids']).union(ids)),
                   context_only_evidence_ids=sorted(set(row['context_only_evidence_ids']).union(ids)))
        status = compare_scope(grant, check, claim, row['tick_ns'])
        if self.conflicts:
            status = 'conflicting_mandate'
        if status == 'registered' and self.revocable:
            review = current.get(REVIEW)
            status = review_status(check, review, row['snapshot_ns'], row['tick_ns'],
                                   since=previous_tick if self.renew_each_tick else None)
            if status == 'registered' and review is not None:
                row['valid_until_ns'] = min(row['valid_until_ns'], review.end_ns)
        if status == 'registered':
            code = CODES[grant.scope.resource]
            if (row['queue_status'] != 'complete_census' or len(row['work_evidence_ids']) != 1
                    or len(queue.census.items) != 1 or queue.census.items[0][0] != claim['operation_id']
                    or queue.census.items[0][2] is None
                    or row['work_at_snapshot'][queue.census.items[0][1]] != ACTIVE):
                status = 'unverified_scope_work'
            elif queue.census.items[0][1] != code:
                status = 'outside_mandate'
            else:
                status = 'within_mandate'
                row.update(mandate_code=code, work_evidence_used=True,
                           valid_until_ns=min(row['valid_until_ns'], grant.end_ns, check.end_ns, queue.end))
        row['mandate_status'] = status
        if status != 'within_mandate':
            row.update(phases=list(PHASES), reason=status, work_evidence_used=False, valid_until_ns=None)


def verify_scope(key, sources, row, proofs, *, previous_tick=None):
    """Check independent receiver-side copies and original arrival times."""
    from .task_replay import QUEUE, read_observation
    from workflow_queue_lineage.method import TARGET_DEPTH

    if not isinstance(proofs, (tuple, list)) or len(proofs) not in (3, 4):
        return False
    facts = {}
    try:
        for record in proofs:
            if not isinstance(record, dict) or set(record) != {'evidence_id', 'source_id', 'body', 'available_ns'}:
                return False
            fact = read_observation(key, sources, True, record['evidence_id'], record['source_id'],
                                    record['body'], record['available_ns'], measured_work=True)
            facts[fact.kind] = fact
        if len(facts) != len(proofs) or set(facts) not in (TYPES | {QUEUE}, REVOCABLE | {QUEUE}):
            return False
        grant, check, queue = (facts[k] for k in (GRANT, CHECK, QUEUE))
        claim, tick, expiry = row['operation_binding'], row['tick_ns'], row['valid_until_ns']
        authority = mandate_issuer(sources)
        if REVIEW in sources[authority]['kinds']:
            review = facts.get(REVIEW)
            since = None
            if sources[authority].get('renew_each_tick'):
                if type(previous_tick) is not int or not -1 <= previous_tick < tick:
                    return False
                since = previous_tick
            if (review_status(check, review, queue.start_ns, tick, since=since) != 'registered'
                    or review is not None and (review.source_id != authority or expiry > review.end_ns)):
                return False
        if not (compare_scope(grant, check, claim, tick) == 'registered'
                and grant.source_id == check.source_id == authority
                and sorted(f.evidence_id for f in facts.values() if f.kind != QUEUE) == row['mandate_evidence_ids']
                and row['work_evidence_ids'] == [queue.evidence_id]
                and queue.census.complete and len(queue.census.items) == 1
                and claim['asof_ns'] <= queue.start_ns == row['snapshot_ns']
                and queue.available_ns < tick < expiry <= min(grant.end_ns, check.end_ns, queue.end_ns)):
            return False
        token, code, initial, _ = queue.census.items[0]
        return (token == claim['operation_id'] and initial == TARGET_DEPTH
                and code == row['mandate_code'] == CODES[grant.scope.resource])
    except (ValueError, KeyError, TypeError):
        return False
