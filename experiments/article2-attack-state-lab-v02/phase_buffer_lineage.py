"""Passive two-stage task provenance. No inference of intent from a mismatch.

Maps list, for each output position, which input supplied it. Both maps
must come from the same registered invocation, buffer and first page.
The caller supplies observed, authenticated channels and the current key.
"""
from typing import NamedTuple

ALL = 63
DOMAIN = 1 | (1 << 3) | (1 << 5)
TTL = 250_000_000


class Binding(NamedTuple):
    session: str
    task: str
    request: str
    buffer: str
    page: int


class Mandate(NamedTuple):
    binding: Binding
    rows: tuple
    registered: int


class Transfer(NamedTuple):
    stage: str
    binding: Binding
    received: int
    keys: tuple
    values: tuple


class Decision(NamedTuple):
    possible: int = ALL
    changes: tuple | None = None


def _valid(key):
    return (type(key) is Binding and type(key.page) is int and key.page == 1
            and all(type(x) is str and 0 < len(x) <= 128 and x.strip() for x in key[:-1]))


def _permutation(x, n):
    return (type(x) is tuple and len(x) == n
            and all(type(i) is int and 0 <= i < n for i in x)
            and len(set(x)) == n)


def _ns(t):
    return type(t) is int and t >= 0


def _edge(binding, mandate, edge, stage, start, at):
    return (_valid(binding) and _ns(start) and _ns(at) and start < at < start + TTL
            and type(mandate) is Mandate and _valid(mandate.binding)
            and mandate.binding == binding and _ns(mandate.registered)
            and mandate.registered < start and type(mandate.rows) is tuple
            and 2 <= len(mandate.rows) <= 4096
            and _permutation(mandate.rows, len(mandate.rows))
            and type(edge) is Transfer and _valid(edge.binding)
            and edge.binding == binding and _ns(edge.received)
            and type(edge.stage) is str and edge.stage == stage
            and start <= edge.received <= at
            and _permutation(edge.keys, len(mandate.rows))
            and _permutation(edge.values, len(mandate.rows)))


def estimate(binding, mandate, origin, use, *, start, at, exercise=False,
             allow_routine_error=True):
    """Report changed dependencies even if attribution of an incident is unknown.

    mandate is the owner map registered before start. origin maps buffer
    cells to source rows, use maps recipients to cells. Never derive causal
    order from equality of clock readings. An absent channel is unknown.
    """
    if not (_edge(binding, mandate, origin, 'origin', start, at) and
            _edge(binding, mandate, use, 'use', start, at)):
        return Decision()
    mandate = mandate.rows
    changes = tuple(tuple(d for d, j in enumerate(read) if written[j] != mandate[d])
                    for written, read in ((origin.keys, use.keys),
                                          (origin.values, use.values)))
    bits = tuple(bool(row) for row in changes)
    mask = ALL
    if exercise is True and len(mandate) == 2:
        # Valid only for the explicit two-row closed teaching scenario.
        mask = {(False, False): 1, (True, False): 8,
                (False, True): 32}.get(bits, ALL)
        if allow_routine_error is not False:
            mask |= 1
    return Decision(mask, changes)


def partial(binding, mandate, edge, *, start, at, exercise=False):
    """Comparison arm with just one map. Each missing permutation is free."""
    if (type(edge) is Transfer and type(edge.stage) is str
            and edge.stage in ('origin', 'use')
            and _edge(binding, mandate, edge, edge.stage, start, at)
            and exercise is True and len(mandate.rows) == 2):
        return DOMAIN
    return ALL
