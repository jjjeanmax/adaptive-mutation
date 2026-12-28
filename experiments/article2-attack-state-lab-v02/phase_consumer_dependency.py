"""Passive evidence of a current dependency, independently of the purpose.

One trusted local adapter provides a complete snapshot of one consumer
and a prior version comparison at that consumer on the same monotonic
clock. Only established, immutable identifiers participate in matching.
"""
from typing import NamedTuple
from phase_request_history import key
from phase_request_two_lines import GAP

BOTH, NEED, FREE = 3, 1, 2


class Link(NamedTuple):
    consumer: str
    task: str
    resource: str
    version: int
    future: str


class Snapshot(NamedTuple):
    link: Link
    compared: int
    mismatch: bool
    sampled: int
    waiting: bool
    received: int
    complete: bool


def dependency(link, at, batch):
    """Estimate an outstanding wait after a discrepancy, never an attack label.

    The return describes the latest observation. The source must attest that
    waiting refers to this specific result. A dropped or ambiguous observation
    cannot be treated as an idle consumer.
    """
    if (type(link) is not Link or type(link.version) is not int or link.version < 0
            or not all(key(v) for v in (link.consumer,link.task,link.resource,link.future))
            or type(batch) is not tuple or len(batch)!=1):
        return BOTH
    item = batch[0]
    if (type(item) is not Snapshot or type(item.link) is not Link
            or any(type(x) is not type(y) for x,y in zip(link,item.link))
            or item.link!=link or item.complete is not True
            or type(item.waiting) is not bool or type(item.mismatch) is not bool
            or not all(type(v) is int for v in (item.compared,item.sampled,item.received,at))
            or not 0 <= item.compared <= item.sampled <= item.received < at <= item.compared+GAP):
        return BOTH
    if item.waiting and not item.mismatch:
        return BOTH
    return NEED if item.waiting else FREE


def uses(pairs, observed):
    """Union over a specified use relation, never infer a class from silence.

    Each entry holds an observable dependency and a mask of possible uses.
    Empty or incomplete support for a requested state preserves all uses.
    """
    if type(observed) is not int or observed not in (NEED,FREE,BOTH):
        return BOTH
    by_state = {NEED:0,FREE:0}
    if type(pairs) not in (list,tuple):
        return BOTH
    for pair in pairs:
        if type(pair) not in (list,tuple) or len(pair)!=2:
            return BOTH
        state,mask = pair
        if type(state) is not int or type(mask) is not int or state not in by_state or mask not in (1,2,3):
            return BOTH
        by_state[state] |= mask
    union = 0
    for state,mask in by_state.items():
        if observed & state:
            union |= mask or BOTH
    return union
