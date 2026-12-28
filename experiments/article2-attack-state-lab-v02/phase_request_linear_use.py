"""Passive evidence for a fixed integer linear result and a partition policy.

The dispatcher must supply authenticated, complete manifests and a monotonic
snapshot for one task, one operation, one data version and one consumer.
The partition lists one group per field. Its owner allows publication of
each group sum. No free access to the underlying values is assumed.
Agreement is not a classification of intent or permission to act.
"""
from typing import NamedTuple
from phase_request_information import ALL, MAX_AGE, Observation, _ints, _valid

UNKNOWN, MATCH, MISMATCH = 0, 1, -1
WIDTH = 12
MAX_ID = 2**63 - 1
LIMIT = 2**31 - 1


class Manifest(NamedTuple):
    role: str
    revision: int
    observation: Observation


class Snapshot(NamedTuple):
    key: tuple
    revisions: tuple
    order: Manifest
    groups: Manifest
    program: Manifest


class Evidence(NamedTuple):
    order: int
    owner: int
    phases: int
    until: int


def inspect_use(frame, start, cut, prior):
    """Check only the supplied linear result and its bound revisions.

    A time limit marks expiration, never a promise that revisions won't change.
    Reject invalid input and preserve routine as possible on incomplete evidence.
    """
    if type(prior) is not int or not 1 <= prior <= ALL:
        return Evidence(UNKNOWN,UNKNOWN,ALL,0)
    missing = Evidence(UNKNOWN,UNKNOWN,prior|1,0)
    if (type(frame) is not Snapshot or type(start) is not int or type(cut) is not int
            or not 0 <= start < cut < start+MAX_AGE
            or not _ints(frame.key,7,1,MAX_ID) or not _ints(frame.revisions,3,1,MAX_ID)):
        return missing
    until = start+MAX_AGE
    for doc,role,serial in zip(frame[2:],('order','groups','program'),frame.revisions,strict=True):
        if (type(doc) is not Manifest or type(doc.role) is not str or doc.role!=role
                or type(doc.revision) is not int or doc.revision!=serial
                or not _valid(doc.observation,frame.key,cut)):
            return missing
        until = min(until,doc.observation.end)
    target,groups,weights = (doc.observation.data for doc in frame[2:])
    if (not _ints(target,WIDTH,-LIMIT,LIMIT) or not _ints(groups,WIDTH,1,MAX_ID)
            or not _ints(weights,WIDTH,-LIMIT,LIMIT)):
        return missing
    representatives = {}
    owner = MATCH
    for label,w in zip(groups,weights,strict=True):
        if representatives.setdefault(label,w)!=w:
            owner = MISMATCH
    order = MATCH if weights==target else MISMATCH
    phases = prior|1 if order==owner==MATCH else prior
    return Evidence(order,owner,phases,until)
