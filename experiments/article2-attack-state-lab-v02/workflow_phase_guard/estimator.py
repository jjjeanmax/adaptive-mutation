"""Causal set-valued observer for one independently enrolled, single-handler task."""
from collections import deque

from workflow_phase_review.relation import PHASES, binding_key, natural
from workflow_queue_admission.method import inspect_proof
from workflow_queue_lineage.method import TARGET_DEPTH, inventory


VERSION = 'lab02.enrolled-task-phase-guard/1'
LOCAL_PROFILE = 'lab02.closed-single-handler-file-service/1'
MECHANISMS = {'surface':'q1','access':'q2','inventory':'q3','cross_zone':'q4','readout':'q5'}
LOCAL_COMPATIBLE = {'A': ('q0','q1','q3'), 'B': ('q0','q2','q4','q5')}
ALL = tuple(PHASES)
INCIDENT = ALL[1:]


class Guard:
    """Observe one non-reused enrollment in actual ingress order.

    context_phases is an independently established set of possible purposes for
    the task. An ordinary dispatcher card cannot certify intent. The A/B table
    applies only to the named closed local file-service evidence profile.
    """

    def __init__(self, entity, sid, epoch, scope, clock_domain, task_token, *, max_age_ns,
                 evidence_profile=None, context_phases=None):
        self.binding = binding_key([entity,sid,epoch,scope,clock_domain])
        if not isinstance(task_token,str) or not task_token.strip() or not natural(max_age_ns) or max_age_ns==0:
            raise ValueError('invalid owner enrollment or age')
        self.task_token = task_token
        self.max_age_ns = max_age_ns
        self.profile_verified = evidence_profile == LOCAL_PROFILE
        if context_phases is None:
            context_phases = ALL
        if (not isinstance(context_phases,(tuple,list)) or not context_phases
                or any(phase not in ALL for phase in context_phases)):
            raise ValueError('invalid independent context phases')
        self.context_phases = tuple(q for q in ALL if q in context_phases)
        self.pending = deque()
        self.last_tick = -1
        self.last_ingress = -1
        self.card_data = None
        self.card_conflict = False
        self.census_ns = None
        self.census_revision = -1
        self.last_content = None
        self.census_state = 'no_snapshot'
        self.birth = None
        self.identity_conflict = False
        self.completed = False

    def _accept(self, binding, available, kind, value):
        if not isinstance(binding,(list,tuple)) or tuple(binding)!=self.binding:
            return 'foreign_binding'
        if not natural(available) or available < max(self.last_tick,self.last_ingress):
            return 'invalid_ingress'
        self.last_ingress = available
        self.pending.append((available,kind,value))
        return 'queued'

    def card(self, *, binding, task_token, ticket, mechanisms, start_ns, end_ns, available_ns, work_token=None):
        if task_token != self.task_token:
            return 'foreign_task'
        if not all(natural(v) for v in (start_ns,end_ns,available_ns)) or end_ns<=start_ns:
            return self._accept(binding,available_ns,'card',None)
        if (ticket not in ('routine','exercise') or not isinstance(mechanisms,(list,tuple))
                or not all(isinstance(m,str) and m in MECHANISMS for m in mechanisms)
                or (work_token is not None and (not isinstance(work_token,str) or not work_token.strip()))):
            return self._accept(binding,available_ns,'card',None)
        stated = {MECHANISMS[m] for m in mechanisms}
        candidates = tuple(q for q in INCIDENT if q in stated)
        value = (ticket,candidates,start_ns,end_ns,work_token)
        return self._accept(binding,available_ns,'card',value)

    def finish(self, *, binding, task_token, source_ns, available_ns):
        if task_token != self.task_token:
            return 'foreign_task'
        if not natural(source_ns) or not natural(available_ns) or source_ns>available_ns:
            return 'invalid_finish'
        return self._accept(binding,available_ns,'finish',source_ns)

    def snapshot(self, *, binding, source_ns, available_ns, revision, items, complete=True):
        if not natural(source_ns) or not natural(available_ns) or source_ns>available_ns or not natural(revision):
            return self._accept(binding,available_ns,'invalid_census',None)
        state = 'incomplete_snapshot'
        observed = None
        if complete is True:
            state = 'malformed_snapshot'
            if isinstance(items,(tuple,list)) and all(isinstance(r,(tuple,list)) and len(r)==4 for r in items):
                counts = inventory([r[:3] for r in items])
                if counts is not None:
                    state = 'target_absent_at_snapshot'
                    for code,token,depth,receipt in items:
                        if token != self.task_token:
                            continue
                        status,proof = inspect_proof(receipt,(*self.binding[1:3],code,token),depth,source_ns,revision)
                        if status!='verified' or proof[0]!=TARGET_DEPTH:
                            state = 'target_receipt_missing' if status=='missing' else 'target_receipt_invalid'
                        else:
                            state = code
                        observed = (code,depth,proof)
        return self._accept(binding,available_ns,'snapshot',(source_ns,revision,state,observed))

    def _apply_snapshot(self, record):
        source,revision,state,observed = record
        if self.census_ns is not None and (source<self.census_ns or revision<self.census_revision):
            return
        if (revision==self.census_revision and self.last_content is not None
                and self.last_content!=(state,observed) and state not in ('malformed_snapshot','incomplete_snapshot')):
            self.identity_conflict = True
        if observed is not None and state in ('A','B'):
            code,_,proof = observed
            if self.birth is not None and self.birth!=(code,proof):
                self.identity_conflict = True
            self.birth = code,proof
        self.census_state = state
        self.census_ns,self.census_revision = source,revision
        self.last_content = None if state in ('malformed_snapshot','incomplete_snapshot') else (state,observed)

    def decide(self, tick_ns):
        if not natural(tick_ns) or tick_ns<self.last_tick:
            raise ValueError('ticks must be nondecreasing')
        self.last_tick = tick_ns
        while self.pending and self.pending[0][0]<tick_ns:
            _,kind,value = self.pending.popleft()
            if kind=='card':
                if value is None or self.card_data is not None and self.card_data!=value:
                    self.card_conflict = True
                else:
                    self.card_data = value
            elif kind=='finish':
                self.completed = True
            elif kind=='snapshot':
                self._apply_snapshot(value)
            else:
                self.census_state = 'malformed_snapshot'
        age = None if self.census_ns is None else tick_ns-self.census_ns
        state = self.census_state
        if age is not None and age>self.max_age_ns:
            state = 'stale_snapshot'
        if self.identity_conflict:
            state = 'target_identity_conflict'
        phases,plain,reason = ALL,ALL,'no_task_context'
        if not self.profile_verified:
            reason = 'unsupported_evidence_profile'
        elif self.completed:
            state,reason = 'completed','task_completed'
        elif self.card_conflict:
            reason = 'conflicting_task_context'
        elif self.card_data is not None:
            ticket,candidates,start,end,token = self.card_data
            if not start<=tick_ns<end:
                reason = 'task_context_not_started' if tick_ns<start else 'task_context_expired'
            else:
                # The enrolled purposes are available to both arms. A statement
                # from the dispatcher is a consistency check, never proof of purpose.
                plain = self.context_phases if len(self.context_phases)>1 else ALL
                stated = ('q0',) if ticket=='routine' else candidates or INCIDENT
                if token is not None and token!=self.task_token:
                    plain,reason = ALL,'work_token_mismatch'
                elif not any(phase in self.context_phases for phase in stated):
                    plain,reason = ALL,'task_purpose_conflict'
                elif state in ('target_receipt_invalid','target_identity_conflict','malformed_snapshot'):
                    reason = state
                elif state not in LOCAL_COMPATIBLE:
                    phases,reason = plain,state
                elif self.birth[1][1] < start:
                    reason = 'admission_precedes_task_context'
                else:
                    compatible = tuple(q for q in self.context_phases if q in LOCAL_COMPATIBLE[state])
                    if any(q in stated for q in compatible):
                        phases = compatible
                        reason = 'verified_task_operation' if len(phases)==1 else 'operation_purpose_ambiguous'
                    else:
                        reason = 'mechanism_type_conflict'
        return {'version':VERSION,'evidence_profile':LOCAL_PROFILE if self.profile_verified else None,
                'binding':list(self.binding),'tick_ns':tick_ns,'phases':list(phases),
                'context_only_phases':list(plain),'reason':reason,'work_at_snapshot':state,
                'snapshot_ns':self.census_ns,'work_age_ns':age}
