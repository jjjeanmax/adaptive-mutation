"""Receive an immutable estimate only after the final computation and recheck at use.

Local enrolled execution and monotonic clock only. The caller must take a
fresh decision if processing is deferred, the bound task stops, or the handle
can be rebound. This estimator never authorizes or performs a mutation.
"""
from dataclasses import dataclass
from time import monotonic_ns

from .evaluate import names, natural
from .task_live_object import ALL, decide


@dataclass(frozen=True)
class Delivery:
    identity: tuple
    target: str
    finished: int
    expires: int
    phases: tuple
    reason: str

    def current(self, identity, target, *, active, clock=monotonic_ns):
        """Check the consumer clock, not the timestamp at classifier entry."""
        if (active is not True or not isinstance(identity,(tuple,list))
                or self.identity!=tuple(identity) or self.target!=target):
            return ALL
        at = clock()
        if not natural(at) or not self.finished<=at<self.expires:
            return ALL
        return self.phases


def finish(message,identity,local,original,current,anchor,accepted,deadline,*,clock=monotonic_ns):
    """No externally supplied result or finish time in the live path."""
    before = clock()
    answer = decide(message,identity,local,original,current,anchor,accepted,before,deadline)
    phases = tuple(answer['live'])
    reason = answer['reason']
    def invalid(why):
        return Delivery((),'',0,0,ALL,why)
    if (phases==ALL or not isinstance(identity,(list,tuple)) or len(identity)!=4
            or not names(list(identity)) or not names([current])):
        return invalid(reason)
    bound = tuple(identity)
    limit = min(message['expires'],deadline)
    finished = clock()
    if not natural(finished) or finished<before:
        return invalid('invalid_clock')
    if finished>=limit:
        return invalid('expired_during_check')
    return Delivery(bound,current,finished,limit,phases,reason)
