"""Join pre-approved byte provenance, draft and observed state. No task labels.

The three records are independent of registration and serial execution. The
writer supplies only draft bytes. An applied value is visible at the receiver
alone. This diagnostic cannot authorize an intervention or certify intent.
"""
from collections import defaultdict
from dataclasses import dataclass

from .evaluate import names, natural, require
from .task_assignment import OPERATION, EXECUTION, verified, valid_digest
from .task_usage import ROLE
from .relation import PHASES


ORDER = 'task_field_allowance'
DRAFT = 'task_field_draft'
SAVED = 'task_committed_fields'
TYPES = frozenset((ORDER, DRAFT, SAVED))
COLUMNS = ('identifier','value')


def validate(sources, queue):
    policy = [p['kinds'] for p in sources.values()]
    required = TYPES | {OPERATION, EXECUTION, queue}
    require(all(policy.count([k]) == 1 for k in required) and
            all(len(p)==1 and p[0] in required | {'task_completion_recorded'} for p in policy) and
            any(p.get('without_purpose') and p['kinds']==[OPERATION] for p in sources.values()),
            'committed use requires separate task, queue, execution, order, writer and receiver sources')


@dataclass(frozen=True)
class Fields:
    part: int
    transaction: str
    rows: tuple

    @classmethod
    def parse(cls, body):
        part = body['part']
        tx = body['transaction']
        values = body['fields']
        require(natural(part) and part in (1,2) and names([tx]) and
                type(values) is list and len(values)==2 and all(type(v) is dict for v in values),
                'invalid part or transaction')
        order = body['kind']==ORDER
        fields = {'column','expected','alternate'} if order else {'slot','digest'}
        require(all(v.keys()==fields for v in values), 'unexpected field or pre-filled label')
        if order:
            require(names([v['column'] for v in values]) and {v['column'] for v in values}==set(COLUMNS),
                    'both columns required')
            fingerprints = [v[k] for v in values for k in ('expected','alternate')]
            rows = [(v['column'],v['expected'],v['alternate']) for v in values]
        else:
            require(names([v['slot'] for v in values]), 'missing or repeated slot')
            fingerprints = [v['digest'] for v in values]
            rows = [(v['slot'],v['digest']) for v in values]
        require(names(fingerprints) and all(map(valid_digest,fingerprints)), 'ambiguous field origin')
        return cls(part, tx, tuple(sorted(rows)))


def signal(order, draft, applied):
    """The classifier receives no command containing the proposed final bytes."""
    ref = {token:(col,changed) for col,good,other in order.rows
           for token,changed in ((good,False),(other,True))}
    def positions(observed):
        return {slot:ref.get(value) for slot,value in observed.rows}

    first, last = positions(draft), positions(applied)
    if first.keys()!=last.keys() or None in first.values() or None in last.values():
        return None
    if (len({value[0] for value in first.values()})!=2
            or any(first[slot][0]!=last[slot][0] for slot in first)):
        return None

    def delta(mapping):
        cols = [col for col,changed in mapping.values() if changed]
        if len(cols)>1:
            return None
        return ('id' if cols[0]=='identifier' else 'value') if cols else 'none'

    before, after = delta(first), delta(last)
    if before is None or after is None or after not in (before,'none'):
        return None
    return dict(draft=before, applied=after, corrected=before!=after,
                conditional_roles=['q0',ROLE[after]] if after!='none' else ['q0','q3','q5'])


class UsageHistory:
    def __init__(self):
        self.by_part = defaultdict(dict)
        self.tx = {}
        self.slots = {}
        self.bindings = {}
        self.conflicts = set()

    def receive(self, event):
        f = event.frame
        key = event.execution_version, f.part
        slot = self.by_part[key]
        old = slot.setdefault(event.kind,event)
        if old.evidence_id!=event.evidence_id:
            self.conflicts.update((old.evidence_id,event.evidence_id))
        def bind(index, value):
            earlier, ref = index.setdefault(value,(key,event.evidence_id))
            if earlier!=key:
                self.conflicts.update((ref,event.evidence_id))
        bind(self.tx,f.transaction)
        if event.kind!=ORDER:
            for name,_ in f.rows:
                bind(self.slots,name)
        old_token, old_ref = self.bindings.setdefault(event.execution_version,
                                                      (event.work_token,event.evidence_id))
        if old_token!=event.work_token:
            self.conflicts.update((old_ref,event.evidence_id))

    def report(self, row, register, receipt, queue):
        row.update(usage_status='incomplete', phases=list(PHASES), valid_until_ns=None,
                   automatic_defender_action_authorized=False)
        if self.conflicts:
            row.update(usage_status='conflict',evidence_ids=sorted(set(row['evidence_ids']) | self.conflicts))
            return
        if not (verified(row) and receipt and receipt.evidence_id==row.get('execution_evidence_id')
                and row['queue_status']=='complete_census' and row['snapshot_ns']==receipt.start_ns
                and len(queue.ids)==1 and len(queue.census.items)==1):
            return
        token, code, initial, remaining = queue.census.items[0]
        if token!=receipt.work_token or code!='B' or initial!=3 or remaining not in (1,2):
            return
        version, part = receipt.execution_version, 3-remaining
        if any(v not in register.by_version or register.by_version[v].registration.token!=token_seen
               for v,(token_seen,_) in self.bindings.items()):
            row['usage_status']='foreign_operation'
            return
        selected = self.by_part.get((version,part),{})
        row['evidence_ids'] = sorted(set(row['evidence_ids']) | {e.evidence_id for e in selected.values()})
        if selected.keys()!=TYPES:
            return
        order, draft, saved = (selected[k] for k in (ORDER,DRAFT,SAVED))
        if (len({e.frame.transaction for e in selected.values()})!=1 or any(
                e.work_token!=token or row['tick_ns']>=e.end_ns for e in selected.values())
                or not register.latest.start_ns <= order.start_ns <= order.available_ns < draft.start_ns
                or not draft.available_ns < saved.start_ns <= saved.available_ns <= receipt.start_ns
                or any(v>version or (v==version and p>part) for v,p in self.by_part)):
            row['usage_status']='inconsistent_or_stale'
            return
        result = signal(order.frame,draft.frame,saved.frame)
        if result is None:
            row['usage_status']='inconsistent_fields'
            return
        row.update(usage_status='observed',usage=dict(result,part=part,evidence_ids={
            kind:e.evidence_id for kind,e in selected.items()}))
