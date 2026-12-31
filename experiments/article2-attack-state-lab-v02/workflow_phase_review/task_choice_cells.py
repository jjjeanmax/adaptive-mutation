"""Rank-only quantizer for a trusted local sensor. No phase label at setup."""
from bisect import bisect_left
from dataclasses import dataclass

from .task_selection import validate, winners
from .task_selection_slots import Arguments


def partition(lines, lo, hi, count, minimum, maximum, error):
    """Maximise the number of readings with one provable winning row.

    Ties select the lexicographically smallest cell widths. Bounds include
    both endpoints. Error is in integer measurement units, not cell ids.
    """
    validate(lines, lo, hi)
    size = hi - lo + 1
    if (any(type(x) is not int for x in (count, minimum, maximum, error))
            or not 1 <= count <= 128 or not 1 <= minimum <= maximum <= 4096
            or not count*minimum <= size <= count*maximum or size > 4096
            or not 0 <= error <= 2**63):
        raise ValueError("invalid measurement constraints")

    def winner(x):
        return max(range(len(lines)), key=lambda i: lines[i][0]*x + lines[i][1])

    # The first maximum of affine functions occupies an integer interval.
    # A row winning at both extremes wins at every point between them.
    first = [winner(max(lo, x-error)) for x in range(lo, hi+1)]
    last = [winner(min(hi, x+error)) for x in range(lo, hi+1)]
    # At (remaining, offset), store the best achievable score and next width.
    suffix = {size: 0}
    steps = []
    for left in range(1, count+1):
        widths, scores = {}, {}
        bottom = max(size-left*maximum, (count-left)*minimum)
        top = min(size-left*minimum, (count-left)*maximum)
        for start in range(bottom, top+1):
            best = -1
            for width in range(max(minimum, size-start-(left-1)*maximum),
                               min(maximum, size-start-(left-1)*minimum)+1):
                stop = start + width
                score = suffix[stop] + (width if first[start] == last[stop-1] else 0)
                if score > best:
                    best, widths[start] = score, width
            scores[start] = best
        suffix = scores
        steps.append(widths)
    pos, out = 0, []
    for layer in reversed(steps):
        width = layer[pos]
        out.append((lo+pos, lo+pos+width-1))
        pos += width
    return tuple(out)


@dataclass(frozen=True, slots=True, eq=False)
class Grid:
    """Immutable context shared by the sensor and its single-process observer."""
    lines: tuple
    cells: tuple
    error: int
    ends: tuple
    possible: tuple

    def __init__(self, lines, cells, error):
        if (type(cells) is not tuple or not 1 <= len(cells) <= 128
                or type(error) is not int or not 0 <= error <= 2**63):
            raise ValueError("bad sensor grid")
        for i, cell in enumerate(cells):
            if type(cell) is not tuple or len(cell) != 2:
                raise ValueError("bad cell")
            validate(lines, *cell)
            if i and cell[0] != cells[i-1][1]+1:
                raise ValueError("not a partition")
        lo, hi = cells[0][0], cells[-1][1]
        possible = tuple(sum(1 << i for i in winners(lines, max(lo, a-error), min(hi, b+error)))
                         for a, b in cells)
        for name, value in (("lines", lines), ("cells", cells), ("error", error),
                            ("ends", tuple(b for a, b in cells)), ("possible", possible)):
            object.__setattr__(self, name, value)

    def encode(self, reading):
        if type(reading) is not int or not self.cells[0][0] <= reading <= self.ends[-1]:
            raise ValueError("measurement outside enrolment")
        return bisect_left(self.ends, reading)

    def mechanisms(self, index, arguments):
        if (type(index) is not int or not 0 <= index < len(self.cells)
                or type(arguments) is not Arguments or len(arguments.pairs) != len(self.lines)):
            raise ValueError("invalid cell or live operands")
        rows = self.possible[index]
        return (2 if rows & ~arguments.second_kind else 0) | (4 if rows & arguments.second_kind else 0)


@dataclass(frozen=True, slots=True, eq=False)
class Attempt:
    group: str
    task: str
    run: int
    worker: str

    def __post_init__(self):
        if (any(type(x) is not str or not x.strip() for x in (self.group, self.task, self.worker))
                or type(self.run) is not int or self.run < 0):
            raise ValueError("unbound attempt")


@dataclass(frozen=True, slots=True)
class Sample:
    attempt: Attempt
    grid: Grid
    index: int
    at: int


ALL = 63
DEADLINE = 250_000_000


class StagedChoice:
    """Single serialized, one-shot, local diagnostic. Monotonic nanoseconds.

    Only the trusted scheduler can attest the unique live execution, only
    the embedded sensor can bind the physical reading to the active grid.
    The actual phase is never part of registration. No authority to act.
    """
    automatic_defender_action_authorized = False

    def __init__(self, attempt, grid, opened, prepared, *, observer=None):
        if (type(attempt) is not Attempt or type(grid) is not Grid
                or type(opened) is not int or type(prepared) is not int
                or not 0 <= opened < prepared < opened + DEADLINE):
            raise ValueError("preparation not accounted for")
        self.attempt, self.grid, self.prepared = attempt, grid, prepared
        self._observer = observer
        self._closed = False

    def cancel(self):
        self._closed = True

    def observe(self, active, grid, arguments, sample, tick, *, unique, membership=None):
        """Return a provisional mask, valid only at this event.

        The caller must time actual delivery independently. A later stop
        cannot certify q0. A new task or retry requires a new instance.
        """
        if self._closed:
            return ALL
        self._closed = True
        if (unique is not True or active is not self.attempt or grid is not self.grid
                or type(sample) is not Sample or sample.attempt is not active
                or sample.grid is not grid or type(sample.at) is not int or type(tick) is not int
                or not self.prepared < sample.at < tick < sample.at + DEADLINE
                or (membership is not None and
                    (type(membership) is not int or membership not in (0, 1)))):
            return ALL
        try:
            kinds = grid.mechanisms(sample.index, arguments)
        except ValueError:
            return ALL
        if membership is None:
            return 1 | kinds
        return 1 if membership == 0 else kinds

    def observe_task(self, observer, active, grid, arguments, sample, tick, *, unique,
                     trigger=None):
        """One-shot local adapter to the existing six-phase observer.

        Observer owns the role evidence and receives no role from the sensor.
        The subclass-free trusted path shares the actual comparison operands.
        Local task ids must already be unique within the observer's session.
        The receiver checks the comparison again, including its policy TTL.
        """
        from .task_replay import TaskPhaseObserver
        from .task_selection import Comparison
        if (type(observer) is not TaskPhaseObserver or observer is not self._observer
                or observer.selection_policy is None or observer.key[-1] != self.attempt.task):
            self.cancel()
            raise ValueError("isolated comparison observer required")
        frame = None
        mask = self.observe(active, grid, arguments, sample, tick, unique=unique)
        if mask != ALL and arguments.policy is observer.selection_policy:
            start, end = grid.cells[sample.index]
            lo = max(grid.cells[0][0], start - grid.error)
            hi = min(grid.ends[-1], end + grid.error)
            frame = Comparison(observer.key, arguments.policy.source, "first-local-choice",
                               sample.at, sample.at, grid.lines, arguments.pairs, lo, hi)
        if observer.require_trigger:
            from .task_trigger import Evidence, Launch
            # The scheduler's local run counter is zero-based. Only the
            # first attempt may consume context under this profile.
            if (frame is None or type(trigger) is not Evidence
                    or type(trigger.launch) is not Launch or self.attempt.run != 0
                    or trigger.launch.run != self.attempt.group):
                trigger = None
        result = observer.decide(tick, selection=frame, trigger=trigger)
        if result["selection_status"] == "observed":
            if sum(1 << m for m in result["selection_mechanisms"]) != (mask & ~1):
                raise ValueError("disagreement between precomputed and direct support")
        return result
