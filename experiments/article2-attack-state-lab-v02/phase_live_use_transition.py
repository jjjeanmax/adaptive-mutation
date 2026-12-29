"""Task-scoped estimates from observed use, separate from incident verdicts.

Closed-world masks are hypotheses for shadow evaluation, never a grant.
All cells must come from the specified row of the same scoped document.
A trace reflects explicit operands, not implicit branches or later rewrites.
Completeness and authenticity of inputs must be checked by the adapter.
"""
from typing import NamedTuple

from phase_queue_retirement import Generation, Signal

ALL = 63
DUE = 250_000_000
NAMES = ("unknown", "order", "use", "linked", "cautious")
# Field bits for a single row: identifier, quantity, unit price.
USES = {1: 3, 2: 5, 6: 0}
UNKNOWN = (ALL,) * len(NAMES)


class Work(NamedTuple):
    task: Generation
    document: int
    revision: int
    owner: int
    rows: int
    start: int
    grant: int


class Trace(NamedTuple):
    task: Generation
    document: int
    revision: int
    owner: int
    operands: tuple
    observed: int


def _positive(v):
    return type(v) is int and v > 0


def _task(t):
    return type(t) is Generation and all(_positive(i) for i in t)


def _use(work, trace, at):
    if (type(trace) is not Trace or not _task(trace.task)
            or not all(_positive(i) for i in trace[1:4]) or trace[:4] != work[:4]
            or not _positive(trace.observed) or not work.start < trace.observed <= at
            or type(trace.operands) is not tuple or len(trace.operands) != work.rows):
        return None
    # Flatten each row's field set to 8*row + mask. The producer emits
    # zero for mixed rows or unsupported operations, so ambiguity stays.
    cells = trace.operands
    first = cells[0]
    if type(first) is not int or first not in USES:
        return None
    for i, cell in enumerate(cells):
        if type(cell) is not int or cell != 8*i + first:
            return None
    return USES[first]


def forecast(work, retired, trace, at):
    """Report simultaneous hypotheses on one authenticated serial stream.

    A signal must have been captured for the immediate predecessor, before
    dispatch. An exit never produces q0. A lost trace tests the order-only
    comparator as well as an unconstrained prediction.
    """
    if (type(work) is not Work or not _task(work.task)
            or not all(_positive(v) for v in work[1:6])
            or type(work.grant) is not int or work.grant not in (0, 3, 5)
            or type(retired) is not Signal or not _task(retired.task)
            or retired.task[:2] != work.task[:2]
            or retired.task.version + 1 != work.task.version
            or not _positive(retired.observed) or retired.observed >= work.start
            or not _positive(at) or not work.start < at < work.start + DUE):
        return UNKNOWN
    usage = _use(work, trace, at)
    if usage is None:
        return ALL, 1, ALL, ALL, ALL
    by_use = 1 << usage
    linked = 1 if usage == work.grant else by_use if usage else ALL
    # Include both routine execution (including an error) and a possible
    # additional purpose even on an exact match. This restricted model
    # assumes the prepared use is binding for this job. Without that
    # assurance only the full set is safe.
    return ALL, 1, by_use, linked, 1 | by_use


class Mark(NamedTuple):
    task: Generation
    document: int
    revision: int
    row: int


class Cell(NamedTuple):
    """Instrumented integer in a restricted straight-line calculation."""
    value: int
    mark: Mark
    fields: int

    def _combine(self, other, value):
        if type(other) is not Cell or self.mark != other.mark:
            raise ValueError("unscoped or cross-row operand")
        return Cell(value, self.mark, self.fields | other.fields)

    def __mul__(self, other):
        return self._combine(other, self.value * other.value)

    def __sub__(self, other):
        return self._combine(other, self.value - other.value)

    def __add__(self, other):
        return self._combine(other, self.value + other.value)


def inputs(work, values):
    """The trusted input adapter creates one identity per physical row."""
    for i, row in enumerate(values):
        if (type(row) is not tuple or len(row) != 3 or
                any(type(x) is not int for x in row)):
            raise ValueError("expected three integer columns")
        mark = Mark(work.task, work.document, work.revision, i)
        yield tuple(Cell(v, mark, 1 << j) for j, v in enumerate(row))


def capture(work, output, clock):
    """Conservative explicit data dependencies, not numerical sensitivities."""
    result = []
    for i, cell in enumerate(output):
        if (type(cell) is not Cell or type(cell.mark) is not Mark
                or cell.mark != Mark(work.task, work.document, work.revision, i)
                or type(cell.fields) is not int or not 1 <= cell.fields <= 7):
            return None
        result.append(8*i + cell.fields)
    return Trace(*work[:4], tuple(result), clock())
