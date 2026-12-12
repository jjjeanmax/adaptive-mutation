"""Use a scoped, measured admission receipt for a request still present in a fresh census."""
from workflow_queue_lineage.method import CODES, MAX_AGE_NS, TARGET_DEPTH, Session as Lineage, natural


def inspect_proof(value, binding, current_depth, source_ns, seq):
    if value is None:
        return 'missing', None
    if not isinstance(value, (tuple, list)) or len(value) != 7:
        return 'invalid', None
    if tuple(value[:4]) != binding or any(type(v) is not str for v in value[:4]):
        return 'wrong_binding', None
    depth, stamp, first_rev = value[4:]
    if (not natural(depth) or depth < current_depth or not natural(stamp)
            or stamp > source_ns or not natural(first_rev) or first_rev > seq
            or (first_rev == seq and depth != current_depth)):
        return 'invalid', None
    return 'verified', (depth, stamp, first_rev)


class Session(Lineage):
    def __init__(self, sid, epoch):
        super().__init__(sid, epoch)
        self.admissions = {}
        self.attached = {}

    def _clear(self, reason):
        super()._clear(reason)
        self.admissions = {}
        self.attached = {}

    def receive(self, sid, epoch, seq, source_ns, ingress_ns, items, *, complete=True):
        # Use the frozen Q3 checks for binding, timing, revisions and complete inventory.
        proofs = {}
        triples = None
        if isinstance(items,(tuple,list)) and all(isinstance(row,(tuple,list)) and len(row)==4 for row in items):
            triples = [row[:3] for row in items]
        status = super().receive(sid,epoch,seq,source_ns,ingress_ns,triples,complete=complete)
        if status in ('foreign_binding','late_or_invalid_ingress'):
            return status
        if status == 'queued':
            for code,token,depth,value in items:
                proofs[token] = inspect_proof(value,(sid,epoch,code,token),depth,source_ns,seq)
        # Extend only the owned buffered packet; the inherited timer dispatches it
        # using strict ingress < original tick, exactly like the Q3 snapshot.
        self.pending[-1] = (*self.pending[-1], proofs)
        return status

    def _apply(self, ingress, source, rev, current, fault, proofs):
        if (fault is None and (source < self.source_watermark or rev < self.revision_watermark
                               or rev <= self.quarantined_revision)):
            return
        previous, stamp, seq = self.previous, self.last_source, self.revision
        continuous = (fault is None and stamp is not None and ingress-stamp <= MAX_AGE_NS
                      and seq <= rev <= seq+1)
        super()._apply(ingress,source,rev,current,fault)
        if self.last_source is None:
            return
        self.attached = {}
        self.admissions = {k:v for k,v in self.admissions.items() if k in current}
        for token,(code,depth) in current.items():
            status, new = proofs[token]
            old = self.admissions.get(token)
            if new is not None and continuous and token not in previous:
                if new[0] != depth or new[2] != rev or new[1] < stamp:
                    status,new = 'contradicts_birth',None
            if old == 'conflict' or (old is not None and new is not None and old != new):
                self.admissions[token] = 'conflict'
                status = 'conflict'
            elif new is not None:
                self.admissions[token] = new
            self.attached[token] = status

    def decide(self,tick_ns):
        base = super().decide(tick_ns)
        point = dict.fromkeys(CODES,0)
        basis = dict.fromkeys(CODES,self.gap or 'observed_other_or_empty')
        quality = {code:{} for code in CODES}
        for token,(code,_) in self.previous.items():
            status = self.attached[token]
            quality[code][status] = quality[code].get(status,0)+1
            original = self.identity_state[token]
            proof = self.admissions.get(token)
            if original == 'three':
                point[code],basis[code] = 1,'witnessed_birth_three'
            elif original != 'other' and isinstance(proof,tuple):
                if proof[0] == TARGET_DEPTH:
                    point[code],basis[code] = 1,'admission_three'
            elif original != 'other' and not point[code]:
                basis[code] = f'{status}_admission_unresolved'
        return {'point':point, 'basis':basis, 'admission_quality':quality}
