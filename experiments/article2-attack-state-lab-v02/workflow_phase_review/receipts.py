"""Passive admission-integrity check shared by consumers of the two frozen W methods."""
from collections import Counter
from dataclasses import dataclass

from workflow_queue_admission.method import Session as QueueSession
from workflow_queue_lineage.method import CODES, MAX_AGE_NS


VERSION = 'lab02.queue-admission-integrity/1'
BLOCKING = {'missing_after_verified', 'wrong_binding', 'invalid', 'conflicting_receipt',
            'contradicts_observed_birth', 'contradicts_observed_depth', 'changed_resource'}


@dataclass
class Admission:
    code: str
    max_depth_seen: int
    first_source: int
    first_revision: int
    # A strictly adjacent complete census can independently bracket the birth.
    birth: tuple | None
    first_proof: tuple | None = None
    conflict: str | None = None

    def observe(self, code, depth, inspected):
        state, proof = inspected
        self.max_depth_seen = max(self.max_depth_seen, depth)
        if self.conflict:
            return self.conflict
        if self.code != code:
            self.conflict = 'changed_resource'
        elif proof is not None:
            if self.first_proof is not None and self.first_proof != proof:
                self.conflict = 'conflicting_receipt'
            elif self.birth is not None:
                birth_depth, lower, upper, revision = self.birth
                if proof[0] != birth_depth or not lower <= proof[1] <= upper or proof[2] != revision:
                    self.conflict = 'contradicts_observed_birth'
            if proof[0] < self.max_depth_seen or proof[1] > self.first_source or proof[2] > self.first_revision:
                self.conflict = self.conflict or 'contradicts_observed_depth'
            if self.first_proof is None:
                self.first_proof = proof
        if self.conflict:
            return self.conflict
        if state == 'missing' and self.first_proof is not None:
            return 'missing_after_verified'
        return state


class ReceiptCheckedSession(QueueSession):
    """Keep immutable evidence for the last complete inventory, including across a blind span.

    A fresh census retires tokens absent from that census. A blind span neither retires a
    token nor resets a known contradiction. No history is kept for retired tokens.
    """
    def __init__(self, sid, epoch):
        super().__init__(sid, epoch)
        self.receipt_history = {}
        self.receipt_state = {}

    def _apply(self, ingress, source, rev, current, fault, proofs):
        if fault is None and (source < self.source_watermark or rev < self.revision_watermark
                              or rev <= self.quarantined_revision):
            return
        previous, stamp, prev_rev = self.previous, self.last_source, self.revision
        adjacent = (fault is None and stamp is not None and ingress-stamp <= MAX_AGE_NS
                    and rev == prev_rev + 1)
        super()._apply(ingress, source, rev, current, fault, proofs)
        if self.last_source is None:
            return
        current_history = {}
        current_state = {}
        for token, (code, depth) in current.items():
            record = self.receipt_history.get(token)
            if record is None:
                birth = (depth, stamp, source, rev) if adjacent and token not in previous else None
                record = Admission(code, depth, source, rev, birth)
            current_state[token] = record.observe(code, depth, proofs[token])
            current_history[token] = record
        self.receipt_history, self.receipt_state = current_history, current_state

    def receipt_diagnostics(self):
        counts = {code: Counter() for code in CODES}
        if self.last_source is not None:
            for token, (code, _) in self.previous.items():
                counts[code][self.receipt_state[token]] += 1
        return {'version': VERSION, 'census': self.gap or 'fresh', 'by_code': counts}
