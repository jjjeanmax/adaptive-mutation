"""Passive historical alternatives with local task witnesses.

Only the point-in-time input mapping is disputed. For stream continuity,
a separate closed-group log must establish the actual service assignment
after the decision. No extrapolation across erroneous closed-group records.
"""
from phase_request_worker_history import GroupHistory, UNKNOWN, Call
from phase_request_relative_span import update, extend
from phase_request_handler_history import FORWARD
from phase_request_two_lines import GAP
from phase_request_origin import Origins
from phase_request_task_intake import valid_job, key, operation


def join(pair, other):
    return pair[0] | other[0], pair[1] | other[1]


def resolve(pair, other, slot, evidence):
    """The pair belongs to slot. Receiving neither history cannot identify it."""
    if type(slot) is not int or slot not in (0,1):
        return UNKNOWN
    if type(evidence) is not int or evidence not in (0,1):
        return join(pair,other)
    return pair if slot==evidence else other


class SourceChoice:
    """One local session. The source owns its two contexts, never their route."""
    def __init__(self,jobs,order=(0,1)):
        if (type(jobs) is not tuple or len(jobs)!=2 or not all(map(valid_job,jobs))
                or jobs[0].session!=jobs[1].session or jobs[0].task==jobs[1].task
                or order not in ((0,1),(1,0)) or not all(type(i) is int for i in order)):
            raise ValueError('distinct jobs in one session required')
        self.registry = Origins()
        self.slots = {job:i for i,job in enumerate(jobs)}
        ports = {i:self.registry.enroll(jobs[i]) for i in order}
        self.callers = ports[0],ports[1]

    def read(self,request,mark):
        owner = self.registry.consume(request,mark)
        return self.slots.get(owner,-1)


class BranchHistory(GroupHistory):
    """Represent the two histories without putting the disputed field in either.

    For a single call, the history chosen at issue is independent of its
    pre-service alias. Other groups retain the usual receipt-based rule.
    Close requires the original and the completion from the corrected ledger.
    """
    def __init__(self,model):
        super().__init__()
        self.model = model

    def _infer(self,q,hist,span,transfer):
        x = extend(self.model.infer(hist,q.method,q.service,q.kind),span)
        if x[0]==49 and transfer and q.method=='POST' and q.kind==FORWARD:
            return 16,x[1]
        return x

    def _alternative(self,q,lane,at):
        span = update(self.series[lane],q.method,at)
        t = self.transfer[lane]
        return self._infer(q,self.past[lane],span,t is not None and 0<at-t<=GAP)

    def evaluate(self,at,calls,receipts):
        """Return (slot of original, mask pair, alternative or None) per call."""
        items = self.issue(at,calls,receipts)
        can_compare = (len(items)==1 and items[0].confirmed>=0 and len(self.live)==2
                       and all(x[3] for x in self.live.values())
                       and all(0<at-t<=GAP for t in self.last))
        records = []
        for item in items:
            k = item.confirmed
            pair = UNKNOWN
            if k>=0 and item.context[k] is not None:
                pair = self._infer(item.call,*item.context[k])
            alt = self._alternative(item.call,1-k,at) if can_compare else None
            records.append((k,pair,alt))
        return records

    def reconcile(self,calls,results):
        """Trusted completion adapter, only after consumption of all choices."""
        if (type(calls) is not tuple or not calls or len(calls)!=len(self.pending)):
            self._stop()
        for q,r in zip(calls,self.pending,strict=True):
            if (type(q) is not Call or not key(q.token) or not key(q.before)
                    or not operation(q.method,q.service,q.kind)
                    or q.token!=r.token or q[2:]!=r[2:]):
                self._stop()
            if q.before!=r.before and (len(calls)!=1 or q.before not in self.live
                                       or r.before not in self.live):
                self._stop()
        self.pending = calls
        self.close(results)
