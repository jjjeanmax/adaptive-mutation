"""Possible first consumers in a closed group of independent prerequisites.

Only positive, immutable acknowledgements. A partial order is an assertion
about processing order at the recipient. Aggregation time alone is not one.
This module returns compatible consumer slots, never an incident verdict.
"""
from typing import NamedTuple

LIMIT_NS = 250_000_000


class Scope(NamedTuple):
    session: int
    task: int
    generation: int
    resource: int
    version: int
    recipient: int
    revision: int


class Need(NamedTuple):
    slot: int
    requires: int    # bitmap of acknowledgements
    threshold: int


class View(NamedTuple):
    scope: Scope
    born: int
    arrived: int
    expires: int
    closed: bool
    before: tuple    # predecessors per acknowledgement, not necessarily closed
    needs: tuple
    serial: bool   # immediate dispatch after each single event, no batches


def _nat(x):
    return type(x) is int and 0 <= x < (1 << 63)


def _scope(s):
    return type(s) is Scope and all(_nat(v) and v for v in s)


def _closure(before):
    if type(before) is not tuple or not 1 <= len(before) <= 14:
        return None
    if not all(_nat(v) and v < 1 << len(before) for v in before):
        return None
    edges = list(before)
    for k in range(len(edges)):
        for i in range(len(edges)):
            if edges[i] & (1 << k):
                edges[i] |= edges[k]
    if any(v & (1 << i) for i, v in enumerate(edges)):
        return None
    return edges



def _frontier(needs, edges):
    """Traverse reachable down-sets only while no consumer is ready."""
    stack = [0]
    seen = bytearray(1 << len(edges))
    result = set()
    full = (1 << len(edges)) - 1
    while stack:
        prefix = stack.pop()
        pending = full ^ prefix
        while pending:
            bit = pending & -pending
            pending ^= bit
            mask = prefix | bit
            if seen[mask] or edges[bit.bit_length()-1] & ~prefix:
                continue
            seen[mask] = 1
            ready = False
            for item in needs:
                if (mask & item.requires).bit_count() >= item.threshold:
                    result.add(item.slot)
                    ready = True
            if not ready:
                stack.append(mask)
            elif len(result) == len(needs):
                return tuple(sorted(result))
    return tuple(sorted(result))


def _valid(view, active, now):
    return (type(view) is View and _scope(active) and _scope(view.scope)
            and active == view.scope and view.closed is True and view.serial is True
            and all(_nat(t) for t in (view.born, view.arrived, now, view.expires))
            and view.born <= view.arrived <= now < view.expires
            and now - view.born <= LIMIT_NS)


def candidates(view, active, now):
    """A closed snapshot with immediate choice after each serial event.

    Shared last events can make several slots ready at once. All such
    winners remain possible, independent of the order of the input tuple.
    Empty means no usable evidence. Revalidate at delivery.
    """
    if not _valid(view, active, now) or type(view.needs) is not tuple or not 1 <= len(view.needs) <= 8:
        return ()
    edges = _closure(view.before)
    if edges is None:
        return ()
    slots = set()
    for r in view.needs:
        if (type(r) is not Need or not _nat(r.slot) or not r.slot or r.slot in slots
                or not _nat(r.requires) or not 0 < r.requires < 1 << len(edges)
                or not _nat(r.threshold) or not 1 <= r.threshold <= r.requires.bit_count()):
            return ()
        slots.add(r.slot)
    return _frontier(view.needs, edges)


def projected(slots, effects):
    """Adapter must bind this complete channel map to the same scope revision."""
    if (type(slots) is not tuple or not slots or type(effects) is not dict
            or not all(_nat(k) and k and _nat(v) for k, v in effects.items())
            or not all(_nat(i) and i and i in effects for i in slots)):
        return ()
    return tuple(sorted({effects[k] for k in slots}))


def register(view, active, slots, now):
    """Revalidate a computed answer against the authority at registration."""
    if (not _valid(view, active, now) or type(slots) is not tuple
            or not all(_nat(i) and i for i in slots)):
        return ()
    return slots
