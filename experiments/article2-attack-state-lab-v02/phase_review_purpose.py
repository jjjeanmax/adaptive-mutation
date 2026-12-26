"""Passive interpretation of the purpose of versioned review work.

A record is visible only after delivery. A later grant never repairs an
earlier revoked grant. Neither purpose is a security incident label.
The caller supplies a trusted version-scoped log and invocation binding.
"""
from typing import NamedTuple

from phase_approval_scope import Document, scope_valid
from phase_invocation import time_ok
from phase_request_history import ALL, key


class Edition(NamedTuple):
    document: Document
    version: str


class Record(NamedTuple):
    edition: Edition
    event: int
    received: int
    kind: str


class Purpose(NamedTuple):
    age: str | None = None
    approved: str | None = None
    direct: str | None = None
    combined: str | None = None
    # True only for an uninterrupted, attributable gate approval.
    continuing: bool | None = None

    def conditional_mask(self, mask):
        """For estimates *dependent* on a continuing gate approval only.

        Never use this as a test of identity, authorization or job liveness.
        No inference of p(q | queue) is available. Widen, never narrow.
        """
        if (self.continuing is True and self.combined=='gate' and
                type(mask) is int and 1<=mask<=ALL):
            return mask
        return ALL


REASONS = {'submit':'check', 'approve':'gate', 'repeat':'check'}
KINDS = frozenset(REASONS) | {'withdraw','block'}


def _scope(x):
    return type(x) is Edition and scope_valid(x.document) and key(x.version)


def _votes(events, at):
    signals = [(when,kind) for when,kind in events
               if when<=at and kind in ('approve','withdraw','block')]
    if not signals:
        return 'check',None
    last = max(t for t,_ in signals)
    states = {k=='approve' for t,k in signals if t==last}
    if len(states)>1:
        return None,None
    return ('gate',last) if True in states else ('check',None)


def infer(edition, trigger, at, records, *, complete):
    """Integer UTC seconds, one edition. Half-open availability at query.

    The first three fields are separate controls, not fallbacks for a
    contradictory combined estimate. Event time is the original dispatch
    trigger, not elapsed job time. Supplying no evidence yields no claim.
    """
    if (complete is not True or not _scope(edition) or not time_ok(at)
            or type(records) is not tuple):
        return Purpose()
    events = []
    for r in records:
        if type(r) is not Record or not time_ok(r.received):
            return Purpose()
        if r.received>=at:
            continue
        if not (_scope(r.edition) and edition==r.edition and time_ok(r.event)
                and r.event<=r.received and type(r.kind) is str and r.kind in KINDS):
            return Purpose()
        events.append((r.event,r.kind))
    starts = [t for t,k in events if k=='submit']
    if len(starts)!=1 or any(t<starts[0] for t,_ in events):
        return Purpose()
    age = 'gate' if at-starts[0]>=3600 else 'check'
    approved,_ = _votes(events,at)
    if not time_ok(trigger) or not starts[0]<=trigger<=at:
        return Purpose(age,approved)
    state,grant = _votes(events,trigger)
    matches = [(t,k) for t,k in events if trigger-1<=t<=trigger and k in REASONS]
    if state is None or len(matches)>1:
        return Purpose(age,approved)
    direct = REASONS[matches[0][1]] if matches else None
    if direct=='gate' and state!='gate':
        return Purpose(age,approved)
    result = direct or state
    active = None
    if result=='gate':
        active = (grant is not None and approved=='gate'
                  and not any(t>grant and k in ('withdraw','block') for t,k in events))
    return Purpose(age,approved,direct,result,active)
