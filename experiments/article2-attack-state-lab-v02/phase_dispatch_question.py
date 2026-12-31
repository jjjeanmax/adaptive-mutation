"""Choose one order to disambiguate by pair or phase support."""
from fractions import Fraction
from typing import NamedTuple

from phase_joint_dispatch import Batch, Links, solve, unknown, accept


class Question(NamedTuple):
    links: Links
    order: int


def restrict(links, i, j):
    rows = list(links.ij)
    rows[i] &= 1 << j
    return links._replace(ij=tuple(rows))


def ask(b, links, *, first=False, phases=False):
    """Use phase support only when explicitly selected. No response yet."""
    initial = solve(b, links)
    if accept(b, initial) is None:
        return None
    n = len(initial.pairs)
    best = None
    original = sum(m.bit_count() == 1 for m in initial.phases)
    improved = False
    for i in range(n):
        group = ((1 << n)-1) << (i*n)
        attempts = [j for j, mask in enumerate(initial.pairs) if mask & group]
        if len(attempts) < 2:
            continue
        if first:
            return Question(links, i)
        scores, hits = [], []
        for j in attempts:
            a = solve(b, restrict(links, i, j))
            if accept(b, a) is None:
                return None
            scores.append(sum(m.bit_count() == 1 for m in a.pairs))
            if phases:
                hits.append(sum(m.bit_count() == 1 for m in a.phases))
                improved |= hits[-1] > original
        choice = (min(scores), Fraction(sum(scores), len(scores)), -i)
        if phases:
            choice = (min(hits), Fraction(sum(hits), len(hits)), *choice)
        if best is None or choice > best:
            best = choice
    if phases and not improved:
        return None
    return None if best is None else Question(links, -best[-1])


def resolve(current, links, request, response):
    """The dispatch adapter binds a response to this exact request object."""
    if type(current) is not Batch:
        raise ValueError("missing batch")
    n = len(current.operations)
    if (type(request) is not Question or request.links is not links
            or type(links) is not Links or links.batch is not current or not current.closed
            or type(request.order) is not int or not 0 <= request.order < n
            or type(response) is not tuple or len(response) != 2 or response[0] is not request
            or type(response[1]) is not int or not 0 <= response[1] < n):
        return unknown(current, "unbound")
    if accept(current, solve(current, links)) is None:
        return unknown(current, "inconsistent")
    return solve(current, restrict(links, request.order, response[1]))
