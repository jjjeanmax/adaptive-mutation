"""Passive two-destination consistency check inside a pinned transaction.

The caller supplies a trusted, complete occupancy snapshot and commitment
identities. No inference from mere termination or coincident timestamps.
"""
from typing import NamedTuple
from phase_request_transaction_binding import (Binding, Event, UNKNOWN, allowed,
                                               natural, resolve)


class Observation(NamedTuple):
    own: int
    occupied: int
    consistent: int
    strict: int
    conditional: int


NONE = Observation(*(UNKNOWN,)*5)


def observe(key, records, revision, peer, evidence, current, exclusive, at):
    """Report likely task bindings. An unknown binding is never a phase."""
    if not (allowed(key) and natural(at) and type(exclusive) is bool
            and type(records) is tuple and type(evidence) is tuple):
        return NONE
    local = resolve(key, records, revision, at).revision
    other = UNKNOWN
    if (exclusive and allowed(peer) and key.task != peer.task and
            (key.session,key.resource,key.version,key.recipient) ==
            (peer.session,peer.resource,peer.version,peer.recipient)):
        place = resolve(peer,evidence,current,at).revision
        if place:
            other = 3-place

    # Silence and contradiction must remain distinct. A damaged, malformed
    # or disputed response cannot be replaced by an inferred destination.
    if not local and any(type(x) is not Event or not natural(x.arrived)
                         or x.arrived < at and (not allowed(x.key)
                         or x.key == key and x.revision == revision) for x in records):
        return Observation(UNKNOWN,other,UNKNOWN,UNKNOWN,UNKNOWN)
    if local and other and local != other:
        return Observation(local,other,UNKNOWN,UNKNOWN,UNKNOWN)
    corroborated = local if local and local == other else UNKNOWN
    fallback = local or (other if natural(revision) and revision > 0 else UNKNOWN)
    return Observation(local,other,local,corroborated,fallback)
