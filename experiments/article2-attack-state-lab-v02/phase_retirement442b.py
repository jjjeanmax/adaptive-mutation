"""One-sided consistency test for passive retirement observations.

A gap larger than elapsed time DOES NOT prove the call began after the switch.
Extra delivery latency has no known upper bound. An observer must have clocks
on a common scale and a trusted per-generation retirement notice. A visible
unexpected completion prevents promotion. No permission is inferred.
"""
from phase_retirement442 import Retirement, observed, _time
from phase_request_graph402 import _check_code


def compatible(previous_target, registered, retired_target, delivered, elapsed_ms):
    if not observed(previous_target, registered, retired_target, delivered):
        return False
    return elapsed_ms is not None and delivered < registered - _time(elapsed_ms) / 1000


class ConsistentRetirement(Retirement):
    def answer(self, history, op, retired):
        if type(retired) is not bool:
            raise ValueError('invalid retirement observation')
        if history:
            _check_code(history[-1][1])
            retired = retired and history[-1][1] in (None, 409)
        return super().answer(history, op, retired)
