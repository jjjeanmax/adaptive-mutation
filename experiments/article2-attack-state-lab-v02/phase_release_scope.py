"""Prospective output observability in a trusted integer aggregation service.

Data service and recipient observations must bind to the SAME version and
complete plan. Immutable homogeneous linear expressions, no branches, no
other releases. Results are evidence on what can be recovered, not motive,
incident attribution, a phase label or permission to apply a defence.
"""
from typing import NamedTuple

WIDTH = 8
BOUND = 65535
PAIR_SUMS = tuple(tuple(int(i//2 == j) for i in range(WIDTH)) for j in range(4))


class Binding(NamedTuple):
    session: int
    generation: int
    task: int
    version: int
    recipient: int


class Part(NamedTuple):
    binding: Binding
    index: int
    rows: tuple


class Permit(NamedTuple):
    binding: Binding
    copy: bool


class Result(NamedTuple):
    kind: str = 'unknown'
    scope: str = 'unknown'
    dimension: int = -1
    extra: int = -1


def _valid(binding):
    return type(binding) is Binding and all(type(i) is int and 0 < i < 2**63 for i in binding)


def _rows(rows):
    return type(rows) is tuple and len(rows) == 4 and all(
        type(row) is tuple and len(row) == WIDTH and
        all(type(v) is int and abs(v) <= BOUND for v in row) for row in rows)


def _rank(rows):
    # Over Q. An integer elimination step scales by a nonzero pivot.
    pivots = {}
    for item in rows:
        row = list(item)
        for i in range(WIDTH):
            a = row[i]
            if not a:
                continue
            if i not in pivots:
                pivots[i] = row
                break
            v = pivots[i]
            row = [v[i]*x - a*y for x,y in zip(row,v)]
    return len(pivots)


def infer(binding, parts, permit, *, current, complete):
    """No conclusion with a stale, untrusted or partial binding.

    Caller checks the current immutable plan at entry. Codes refer to
    linear information available from the union of the two fragments.
    """
    if (complete is not True or not _valid(binding) or not _valid(current)
            or binding != current or type(parts) is not tuple or len(parts) != 2
            or type(permit) is not Permit or type(permit.copy) is not bool
            or not _valid(permit.binding) or permit.binding != binding):
        return Result()
    for i, part in enumerate(parts):
        if (type(part) is not Part or not _valid(part.binding) or part.binding != binding
                or type(part.index) is not int or part.index != i or not _rows(part.rows)):
            return Result()
    rows = parts[0].rows + parts[1].rows
    dim = _rank(rows)
    beyond = _rank(PAIR_SUMS + rows) - len(PAIR_SUMS)
    kind = ('complete' if dim == WIDTH else
            'summary' if dim == len(PAIR_SUMS) and beyond == 0 else 'unknown')
    # A partial disclosure can exceed the mandate without identifying the input.
    return Result(kind, 'within' if permit.copy or not beyond else 'outside', dim, beyond)


def protect_routine(code, finding):
    """Conservative experimental overlay for a matched approved calculation.

    A verified in-scope release warrants keeping q0 among plausible phases.
    No delivery, permission, missing approval or mismatch establishes an
    incident. An unknown primary prediction remains the whole set.
    """
    if type(code) is not int or not 0 <= code <= 6:
        raise ValueError('bad phase')
    if code == 6:
        return 63
    mask = 1 << code
    if type(finding) is Result and finding.scope == 'within':
        mask |= 1
    return mask
