"""One-shot comparison of owner and executor claims, before the next observation cut."""
from collections import Counter
from typing import NamedTuple
from phase_attribution import time_ok, valid
from phase_channel import Request


class Order(NamedTuple):
    session: str
    task: str
    version: int
    tick: int
    call: str


def consistent(session, versions, tick, orders, registered):
    """Return exact pairs only. A second claim for a call voids its first one.

    Orders and authenticated endpoint records are scoped to one batch. The caller
    enforces one-use keys across batches and validates times on ingress.
    """
    if not valid(session) or not time_ok(tick) or not versions or any(
            not valid(t) or not time_ok(v) for t,v in versions.items()):
        raise ValueError('roster')
    left,right=Counter(),Counter()
    approved={}
    for o in orders:
        if type(o) is not Order or not valid(o.call):
            return {}
        left[o.call]+=1
        if (o.session==session and valid(o.task) and time_ok(o.tick) and o.tick==tick
                and time_ok(o.version) and versions.get(o.task)==o.version):
            approved[o.call]=o.task
    found={}
    for lane,r in registered:
        if type(r) is not Request or not valid(r.call):
            return {}
        right[r.call]+=1
        if (valid(lane) and r.session==session and r.task==lane and
                time_ok(r.version) and versions.get(lane)==r.version
                and time_ok(r.serial) and r.serial and time_ok(r.issued)
                and approved.get(r.call)==lane):
            found[r.call]=lane
    return {k:v for k,v in found.items() if left[k]==right[k]==1}


class Deviation(NamedTuple):
    """Observed mismatch, not an incident classification or a permission."""
    outside: bool | None = None
    excess: bool | None = None
    ever: bool | None = None


class OrderHistory:
    """One bounded, gap-free epoch for one independently enrolled task.

    Compare the current operation with its expected list before any outcome.
    No arguments, later events or peers. Ticks order batches; the caller
    separately checks delivery, source integrity, liveness and revocation.
    A version change requires a new enrollment. A common upstream error in
    both bindings or the plan is not detectable here.
    """
    def __init__(self, session, task, version, expected):
        self.active = (valid(session) and valid(task) and time_ok(version)
                       and type(expected) is tuple and 0 < len(expected) <= 4096
                       and all(map(valid, expected)))
        self.session, self.task, self.version = session, task, version
        self.expected = Counter(expected) if self.active else Counter()
        self.calls = set()
        self.last = -1
        self.ever = False

    def step(self, order, request, operation, *, complete):
        if not (self.active and complete is True and valid(operation)
                and type(order) is Order and type(request) is Request
                and time_ok(order.tick) and order.tick > self.last
                and valid(order.call) and order.call not in self.calls
                and request.serial == len(self.calls) + 1
                and consistent(self.session, {self.task:self.version}, order.tick,
                               (order,), ((self.task,request),)).get(order.call) == self.task):
            self.active = False
            return Deviation()
        self.calls.add(order.call)
        self.last = order.tick
        outside = operation not in self.expected
        excess = self.expected[operation] == 0
        if not excess:
            self.expected[operation] -= 1
        self.ever |= outside
        return Deviation(outside,excess,self.ever)
