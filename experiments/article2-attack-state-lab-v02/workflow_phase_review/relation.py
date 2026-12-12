"""Passive set-valued interpretation of scoped, available evidence, independent of phase truth."""
from dataclasses import dataclass

from workflow_queue_lineage.method import CODES
from .receipts import BLOCKING, ReceiptCheckedSession


VERSION = 'lab02.scoped-queue-phase/1'
ONTOLOGY = 'lab02.attack-state.v4'
PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
ACTIVE, ABSENT, UNKNOWN = 'present_at_snapshot', 'absent_at_snapshot', 'insufficient_observations'

# A closing record covers all competing explanations for this *one* task/scope.
# Positive mechanism witnesses are needed in addition to the closure.
PHASE_REQUIREMENTS = {
    'q1': ('external_surface_inventory', None),
    'q2': ('access_attempt_recorded', None),
    'q3': ('post_compromise_inventory_scope', 'A'),
    'q4': ('cross_zone_session_verified', None),
    'q5': ('collection_object_in_goal_registry', 'B'),
}
KINDS = {'benign_exclusive_task', 'incident_exclusive_task', 'session_incident_notice', 'mechanism_inventory_complete',
         *(kind for kind, _ in PHASE_REQUIREMENTS.values())}


def natural(v):
    return type(v) is int and v >= 0


def binding_key(binding):
    if not isinstance(binding, (list, tuple)) or len(binding) != 5 or any(
            not isinstance(v, str) or not v.strip() for v in binding):
        raise ValueError('expected entity, SID, epoch, scope and clock domain')
    return tuple(binding)


@dataclass(frozen=True)
class Witness:
    """Verified operational assertion; archive ingestion authenticates its source separately."""
    binding: tuple
    kind: str
    start_ns: int
    end_ns: int
    available_ns: int
    evidence_id: str
    work_token: str | None = None

    def __post_init__(self):
        object.__setattr__(self, 'binding', binding_key(self.binding))
        if self.kind not in KINDS or not isinstance(self.evidence_id, str) or not self.evidence_id.strip():
            raise ValueError('unsupported operational assertion or missing evidence')
        if not all(natural(v) for v in (self.start_ns, self.end_ns, self.available_ns)) or self.end_ns <= self.start_ns:
            raise ValueError('invalid witness times')
        if self.work_token is not None and (not isinstance(self.work_token, str) or not self.work_token.strip()):
            raise ValueError('invalid observable queue token')


class Observation(ReceiptCheckedSession):
    """Status of matching work in the last causal queue census, alongside the learned point."""

    def snapshot_status(self, tick):
        super().decide(tick)
        self.active_tokens = {code: set() for code in CODES}
        if self.last_source is None:
            return dict.fromkeys(CODES, UNKNOWN)
        result = dict.fromkeys(CODES, ABSENT)
        for token, (code, _) in self.previous.items():
            # Either a witnessed birth or a scoped admission record establishes initial depth.
            trajectory = self.identity_state[token]
            receipt = self.admissions.get(token)
            proof = receipt[0] == 3 if isinstance(receipt, tuple) else None
            observed = {'three': True, 'other': False}.get(trajectory)
            contradictory = (self.receipt_state[token] in BLOCKING or receipt == 'conflict' or
                             self.attached[token] == 'contradicts_birth' or
                             (observed is not None and proof is not None and proof != observed))
            if not contradictory and (observed is True or proof is True):
                result[code] = ACTIVE
                self.active_tokens[code].add(token)
            elif (contradictory or (observed is None and proof is None)) and result[code] != ACTIVE:
                result[code] = UNKNOWN
        return result


def interpret(binding, tick_ns, point, work, witnesses=(), *, snapshot_ns=None, work_tokens=None):
    key = binding_key(binding)
    if not natural(tick_ns) or set(point) != set(CODES) or set(work) != set(CODES):
        raise ValueError('incomplete tick or work observation')
    if any(type(x) is not int or x not in (0, 1) for x in point.values()) or any(
            x not in (ACTIVE, ABSENT, UNKNOWN) for x in work.values()):
        raise ValueError('invalid work status')
    current = [w for w in witnesses if w.binding == key and w.available_ns < tick_ns
               and w.start_ns <= tick_ns < w.end_ns]
    kinds = {w.kind for w in current}
    benign = 'benign_exclusive_task' in kinds
    incident = 'incident_exclusive_task' in kinds
    candidates = PHASES
    if benign and incident:
        reason = 'conflicting_task_context'
    elif benign:
        candidates, reason = ('q0',), 'independently_authorized_exclusive_task'
    elif not incident:
        reason = 'no_exclusive_task_context'
    else:
        candidates, reason = PHASES[1:], 'incident_task_mechanism_open'
        if 'mechanism_inventory_complete' in kinds:
            possible = [phase for phase, (kind, _) in PHASE_REQUIREMENTS.items() if kind in kinds]
            supported = True
            for phase in possible:
                kind, code = PHASE_REQUIREMENTS[phase]
                if code is None:
                    continue
                # Another operation of this SID may run concurrently. Only the same
                # observed request, during this mechanism's interval, joins W to Q.
                active = (work_tokens or {}).get(code, ())
                supported &= (work[code] == ACTIVE and natural(snapshot_ns) and snapshot_ns <= tick_ns and
                              any(w.kind == kind and w.work_token in active and
                                  w.start_ns <= snapshot_ns < w.end_ns for w in current))
            if possible and supported:
                candidates, reason = tuple(possible), 'closed_task_mechanisms'
            else:
                reason = 'mechanism_or_work_evidence_incomplete'
    return {'version': VERSION, 'ontology': ONTOLOGY, 'binding': list(key), 'tick_ns': tick_ns,
            'point': dict(point), 'work_at_snapshot': dict(work), 'phases': list(candidates),
            'reason': reason, 'evidence_ids': sorted({w.evidence_id for w in current})}
