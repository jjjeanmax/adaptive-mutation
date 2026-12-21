"""Passive readback for one registered operation on a trusted service channel.

The service returns the number of delivered parts. The request and response
must be for this exact task, even when both tasks are reading the same object.
The caller owns the channel binding, request nonce and local receive clock.
"""
from dataclasses import dataclass

from .evaluate import natural, names, require
from .relation import PHASES
from .task_assignment import verified
from .task_mandate import CODES
from .task_replay import QUEUE
from workflow_queue_lineage.method import TARGET_DEPTH


@dataclass(frozen=True)
class Readback:
    key: tuple
    token: str
    version: int
    resource: str

    def __post_init__(self):
        require(isinstance(self.key, tuple) and len(self.key) == 6 and
                all(isinstance(field, str) and field.strip() for field in self.key) and
                names([self.token]) and natural(self.version) and self.version > 0
                and self.resource in CODES, 'invalid registered operation')

    def validate(self, kind, nonce, record, *, after_ns, before_ns):
        if not record:
            return 'missing'
        if not isinstance(record, dict) or set(record) != {'request','sent_ns','reply','arrived_ns'}:
            return 'invalid'
        req = dict(op=kind,session=self.key[1],task=self.key[5],nonce=nonce)
        body = record['reply']
        if (kind not in ('probe','inspect') or not names([nonce]) or record['request'] != req
                or not isinstance(body,dict) or body.keys() != req.keys() | {
                    'operation','resource','version','parts','seq','local_ns'}
                or any(body[k] != x for k,x in req.items()) or body['operation'] != self.token
                or not natural(body['version']) or body['version'] != self.version
                or body['resource'] != self.resource or not natural(body['parts'])
                or not natural(body['seq']) or not natural(body['local_ns']) or body['parts'] > TARGET_DEPTH):
            return 'foreign_or_invalid'
        sent, arrived = record['sent_ns'], record['arrived_ns']
        if not all(map(natural,(after_ns,sent,arrived,before_ns))) or not after_ns <= sent <= arrived < before_ns:
            return 'outside_window'
        return 'ended' if body['parts'] == TARGET_DEPTH else 'running'

    def census(self, kind, nonce, record, *, after_ns, before_ns, source):
        status = self.validate(kind,nonce,record,after_ns=after_ns,before_ns=before_ns)
        if status not in ('running','ended'):
            return status, None
        remaining = TARGET_DEPTH - record['reply']['parts']
        items = [dict(operation_id=self.token,resource_kind=self.resource,admitted_units=TARGET_DEPTH,
                      remaining_units=remaining)] if remaining else []
        body = dict(binding=list(self.key[:5]),task_id=self.key[5],source_id=source,kind=QUEUE,
                    asof_ns=record['sent_ns'],complete=True,items=items)
        return status, dict(evidence_id=nonce,source_id=source,body=body)

    def at_use(self, decision, received_ns, nonce, record, *, now_ns, deadline_ns):
        """Narrow a trusted routine result. Never fill gaps or grant an action."""
        state = self.validate('inspect',nonce,record,after_ns=received_ns,before_ns=now_ns)
        out = dict(status=state, phases=list(PHASES), automatic_defender_action_authorized=False)
        if state != 'running':
            return out
        if not isinstance(decision,dict) or decision.get('phases') != ['q0']:
            return dict(out,status='no_routine_decision')
        claim = decision.get('operation_binding')
        tick, expiry = decision.get('tick_ns'), decision.get('valid_until_ns')
        if (not all(map(natural,(tick,expiry,deadline_ns))) or not tick <= received_ns <= now_ns < expiry
                or now_ns > deadline_ns):
            return dict(out,status='expired')
        if (decision.get('binding') != list(self.key[:5]) or decision.get('task_id') != self.key[5]
                or decision.get('task_applicability') != 'unverified' or 'withdrawal_notice' in decision
                or 'input_error' in decision or decision.get('mandate_status') != 'within_mandate'
                or decision.get('mandate_code') != CODES[self.resource] or not isinstance(claim,dict)
                or not names(decision.get('context_only_evidence_ids')) or not verified(decision)
                or claim['operation_id'] != self.token or claim['operation_version'] != self.version
                or not names(decision.get('evidence_ids')) or nonce in decision['evidence_ids']
                or not decision.get('work_evidence_used') or decision.get('queue_status') != 'complete_census'
                or not natural(decision.get('snapshot_ns')) or not claim['asof_ns'] <= decision['snapshot_ns'] < tick
                or not names(decision.get('mandate_evidence_ids')) or len(decision['mandate_evidence_ids']) != 3):
            return dict(out,status='invalid_decision')
        return dict(out,status='current',phases=['q0'])
