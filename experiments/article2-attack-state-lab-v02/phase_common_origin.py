"""Passive diagnostic for the receiver exercise when one origin may fail.

A booking and any copies of the same order share a failure domain.
The caller identifies origins. Independence is never inferred from agreement.
The effect sensor and its channel are assumed to be accurate here.
"""
from typing import NamedTuple
from phase_handoff import ALL, Insert, Invocation, Ticket, infer, valid, time_ok, _key, _recipient


class Claim(NamedTuple):
    key: Invocation
    origin: str
    destinations: tuple
    issued: int
    arrived: int


def possible(event, received, enrolled, claims, *, exercise=False, changed=None,
             complete_values=False, max_bad=1):
    """Union over feasible single-recipient assignments, counting each origin once."""
    if not (exercise is True and type(event) is Insert and _key(enrolled)
            and _key(event.key) and enrolled==event.key and _recipient(event.receiver)
            and time_ok(event.start) and type(claims) is tuple and len(claims)<=32
            and type(max_bad) is int and max_bad in (0,1)):
        return ALL
    roots = {}
    for c in claims:
        if not (type(c) is Claim and _key(c.key) and c.key==enrolled and valid(c.origin)
                and time_ok(c.issued) and time_ok(c.arrived)
                and c.issued<=c.arrived<event.start and type(c.destinations) is tuple
                and 0<len(c.destinations)<=3 and all(map(_recipient,c.destinations))
                and len(set(c.destinations))==len(c.destinations)):
            return ALL
        roots.setdefault(c.origin,set(range(3))).intersection_update(c.destinations)
    allowed = [r for r in range(3) if sum(r not in vs for vs in roots.values())<=max_bad]
    if not allowed or not roots:
        return ALL
    # Compute the compatible effects separately, without granting a vote to
    # any assumed assignment. A recorded value cannot confirm its own purpose.
    other = ((event.receiver+1)%3,)
    extra = infer(Ticket(enrolled,(other,other)),event,received,exercise=True).full
    if extra==ALL or changed is not None and (type(changed) is not bool or event.kind!='bit'):
        return ALL
    if changed and complete_values is True:
        extra = tuple(q for q in extra if q!=2)
        if not extra:
            return ALL
    normal = (0,) if event.receiver in allowed else ()
    return normal + (extra if any(r!=event.receiver for r in allowed) else ())
