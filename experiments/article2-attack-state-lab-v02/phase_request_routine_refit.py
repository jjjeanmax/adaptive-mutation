"""Passive recalibration of a frozen phase model on routine service work.

The original and extended models take the same closed history. The caller
must establish the task binding. These methods do not establish intent.
"""
from phase_request_dispatch_tree import DispatchModel
from phase_request_handler_history import signature
from phase_request_task_intake import UNKNOWN, operation
from phase_request_two_lines import DEPTH

ARMS = ('original','extended','unseen','union')


class PairedModel:
    """Compare two models on identical information. No outcome is fed back."""
    def __init__(self, base, extra, prior, strategy):
        if strategy not in ARMS[2:]:
            raise ValueError('unknown transfer rule')
        self.original = base
        self.extended = extra
        self.prior = prior
        self.union = strategy=='union'

    def infer(self, history, method, service, kind):
        if type(history) is not tuple or len(history)>DEPTH or not operation(method,service,kind):
            return UNKNOWN
        x = self.original.infer(history,method,service,kind)
        if signature(history,method,service,kind) in self.prior:
            return x
        y = self.extended.infer(history,method,service,kind)
        return (x[0]|y[0],x[1]|y[1]) if self.union else y


def models(base, phase, prior):
    """Output order matches ARMS. Use the same threshold for the new tree."""
    original = DispatchModel(base)
    extended = DispatchModel(dict(base,phase=phase))
    known = frozenset(prior)
    return (original,extended,*(PairedModel(original,extended,known,k) for k in ARMS[2:]))
