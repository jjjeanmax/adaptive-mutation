"""An incremental receipt handler for a local, serial, already enrolled line.

The caller supplies completed results in order, never a lookahead flag.
An ambiguous gap withdraws the notice. This is not a task authenticator.
"""
from phase_scope467 import ALPHABET
from phase_request_graph402 import _check_code


class Early:
    __slots__ = ('model','p','d','had','normal','count','override')

    def __init__(self,model):
        self.model = model
        self.p = self.d = 0
        self.had = self.normal = False
        self.count = self.override = 0

    def completed(self,status):
        _check_code(status)
        if not self.had:
            return
        self.count = min(2,self.count+1)
        self.override = self.model.map.get((status,self.normal),0) if self.count==1 else 0

    def request(self,op):
        if type(op) is not str or op not in ALPHABET:
            raise ValueError('bad operation')
        self.p,p = self.model.phase[self.p][op]
        self.d,d = self.model.direct[self.d][op]
        self.normal = d==1
        self.had = True
        k = self.override
        self.count = self.override = 0
        return p,d,k or p,k or d


def busy(used,elapsed,interval):
    """Residual work at the next arrival, in a serial FIFO on one worker."""
    if min(used,elapsed,interval)<0 or any(type(v) is not int for v in (used,elapsed,interval)):
        raise ValueError('nonnegative integer durations required')
    return max(0,used+elapsed-interval)
