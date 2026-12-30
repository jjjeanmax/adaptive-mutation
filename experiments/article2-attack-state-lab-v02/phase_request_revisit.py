"""Passive diagnostic of the first observation after a remote read.

Compare a sequence alone with the same sequence conditional on the prior
estimate. No decision is propagated. A prior phase is NOT proof of the
purpose of a new task. Use a new instance at every trusted work boundary.
"""
from phase_request_arrival import Call
from phase_request_confirmed_chain import Chain
from phase_request_handler_history import CATALOG, DESCRIBE, READ_REMOTE, UNMAPPED
from phase_request_two_lines import ALL


class Revisit(Chain):
    """Reporting experiment only. Track a single pair of linked outcomes."""
    def __init__(self, base, *, require_prior=True):
        super().__init__(base)
        self.require_prior = require_prior
        self.edge = None
        self.original = ALL
        self.pattern = self.changed = False

    def issue(self,event,*,subtype=None):
        self.pattern = self.changed = False
        previous = self.previous
        first = self.edge
        self.edge = None
        mask = super().issue(event,subtype=subtype)
        self.original = mask
        if self.disabled or previous is None or not self.link(event):
            return mask
        at,q = event[:2]
        t,prev,_,answer,_,after,ok,_ = previous
        if (at<=t or not ok or prev.method!='GET' or prev.before!=after
                or q.method!='GET' or type(q) is not Call):
            return mask
        if prev.kind==READ_REMOTE and q.kind==DESCRIBE and prev.service!=q.service:
            self.edge = prev.service,answer
        if (first is None or prev.kind!=DESCRIBE or q.service!=first[0]
                or q.kind not in (CATALOG,DESCRIBE,UNMAPPED)):
            return mask
        self.pattern = True
        if self.require_prior and (first[1]!=32 or answer!=1):
            return mask
        # The base remains unchanged even if the answer is narrowed.
        if mask!=ALL and mask&2:
            self.changed = mask!=2
            return 2
        return mask
