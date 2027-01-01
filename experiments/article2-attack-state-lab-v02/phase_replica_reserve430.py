"""Passive predictions about two synthetic replica cells, never access control."""
from typing import NamedTuple
from phase_replica_dispatch429 import Dispatch, forecast


class Issuance(NamedTuple):
    need: tuple
    grant: tuple | None
    current: tuple


def issue(event):
    """Same fields under a movable and a held assignment.

    The packet rule uses no registry generation. It may retain a stale grant.
    New rules consume the current snapshot before putting work on the queue.
    """
    null = (None,)*5
    if type(event) is not Issuance or type(event.current) is not tuple or len(event.current)!=2:
        return null
    need,grant,current = event
    fresh = forecast(Dispatch(need,current[0],None,current))
    if fresh[0] is None:
        return null
    if grant is not None and (type(grant) is not tuple or len(grant)!=2):
        return null
    packet = None if grant is None else forecast(Dispatch(need,grant[0],grant,None))[-1]
    return packet, fresh[1], fresh[5], fresh[6], fresh[7]
