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
