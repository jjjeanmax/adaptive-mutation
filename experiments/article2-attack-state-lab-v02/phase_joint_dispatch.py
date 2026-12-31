"""Join partial one-use order, attempt and destination observations.

The adapter must provide the entire admitted batch, every true edge, and the
current attempt identities. Only the optional owner register supplies roles.
No default action is authorised by a match or a missing role.
"""
from dataclasses import dataclass
from typing import NamedTuple

ALL = 63
# An operation specifies a mechanical type in the closed laboratory service.
OPERATIONS = ("list", "reserve", "lookup", "forward", "store")
LIMIT = 8


@dataclass(frozen=True, slots=True, eq=False)
class Batch:
    # Each admission or replacement gets a new identity, even with equal data.
    operations: tuple[str, ...]    # by attempt
    incident: tuple[bool | None, ...]   # by order
    closed: bool = True

    def __post_init__(self):
        if (type(self.operations) is not tuple or not 1 <= len(self.operations) <= LIMIT
                or any(type(x) is not str or x not in OPERATIONS for x in self.operations)
                or type(self.incident) is not tuple or len(self.operations) != len(self.incident)
                or any(x is not None and type(x) is not bool for x in self.incident)
                or type(self.closed) is not bool):
            raise ValueError("invalid batch")


class Links(NamedTuple):
    batch: Batch
    ij: tuple[int, ...]   # order -> attempt bitmap
    jk: tuple[int, ...]   # attempt -> reserved destination bitmap
    ik: tuple[int, ...]   # order -> destination bitmap


class Answer(NamedTuple):
    batch: Batch
    pairs: tuple[int, ...]  # per attempt, bit i*n+k
    phases: tuple[int, ...]
    status: str


def unknown(b, reason):
    n = len(b.operations)
    return Answer(b, ((1 << (n*n))-1,)*n, (ALL,)*n, reason)


def accept(current, answer):
    """Call under the owner's lock together with consuming the observation."""
    if (type(current) is not Batch or not current.closed or type(answer) is not Answer
            or current is not answer.batch or answer.status != "ok"):
        return None
    return answer


def bits(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length()-1
        mask ^= bit


class Exhausted(Exception):
    pass


def solve(b, links, method="joint", budget=20000):
    """Find all supported pairs. A budget exit discards even proven partial hits."""
    if type(b) is not Batch:
        raise ValueError("missing batch")
    n = len(b.operations)
    if not b.closed or type(links) is not Links or links.batch is not b:
        return unknown(b, "unbound")
    if type(budget) is not int or budget < 1:
        return unknown(b, "limit")
    if method not in ("joint", "local", "separate"):
        raise ValueError("unknown method")
    if any(type(r) is not tuple or len(r) != n or
           any(type(m) is not int or not 0 <= m < 1 << n for m in r)
           for r in links[1:]):
        return unknown(b, "invalid")
    ij, jk, ik = links[1:]

    def charge():
        nonlocal budget
        budget -= 1
        if budget < 0:
            raise Exhausted

    def bipartite(rows):
        # Each visited state has a reachable prefix. Keep every edge with
        # at least one feasible suffix. Reuse equal sets of occupied columns.
        support = [0]*n
        memo = {}

        def visit(used):
            if used in memo:
                return memo[used]
            charge()
            row = used.bit_count()
            if row == n:
                return True
            feasible = False
            for col in bits(rows[row] & ~used):
                if visit(used | 1 << col):
                    support[row] |= 1 << col
                    feasible = True
            memo[used] = feasible
            return feasible

        return tuple(support) if visit(0) else (0,)*n

    support = [0]*n
    memo = {}

    def visit(orders, destinations):
        state = orders, destinations
        if state in memo:
            return memo[state]
        charge()
        j = orders.bit_count()
        if j == n:
            return True
        feasible = False
        for i in bits(eligible[j] & ~orders):
            for k in bits(ik[i] & jk[j] & ~destinations):
                if visit(orders | 1 << i, destinations | 1 << k):
                    support[j] |= 1 << (i*n+k)
                    feasible = True
        memo[state] = feasible
        return feasible

    try:
        if method == "separate":
            ij, jk, ik = map(bipartite, (ij, jk, ik))
        eligible = tuple(sum(1 << i for i in range(n) if ij[i] & 1 << j)
                         for j in range(n))
        if method == "joint":
            visit(0, 0)
        else:
            for j in range(n):
                for i in bits(eligible[j]):
                    support[j] |= (jk[j] & ik[i]) << (i*n)
    except Exhausted:
        return unknown(b, "limit")
    if not all(support):
        return unknown(b, "inconsistent")
    return Answer(b, tuple(support), project(b, support), "ok")


def project(b, support):
    """Project pairs to phases only under explicit owner evidence and mechanism."""
    n = len(b.operations)
    if len(support) != n or not b.closed:
        return (ALL,)*n
    out = []
    for j, mask in enumerate(support):
        if type(mask) is not int or not 0 < mask < 1 << (n*n):
            return (ALL,)*n
        active = 1 << (1 + OPERATIONS.index(b.operations[j]))
        phase = 0
        for i, binding in enumerate(b.incident):
            if (mask >> (i*n)) & ((1 << n)-1):
                if binding is not True:
                    phase |= 1
                if binding is not False:
                    phase |= active
        out.append(phase)
    return tuple(out)
