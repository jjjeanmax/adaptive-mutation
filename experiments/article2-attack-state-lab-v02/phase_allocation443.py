"""Passive diagnostic for a complete one-to-one work allocation.

An authenticated producer of the snapshot must guarantee completeness,
fixed eligibility and a generation change on *any* revision. A known edge
count only detects missing rows, not substitution. A sink type describes
technical data use. It cannot certify a benign or malicious purpose.
"""
from collections import deque
from dataclasses import dataclass
from threading import Lock
from time import perf_counter_ns


RECOVERY, INVENTORY, UNKNOWN = 1, 2, 3


def feasible(rows, focus):
    """Which sinks can receive this source in a perfect matching?

    First find one perfect matching by successive augmenting paths. Direct
    each eligible edge toward the current holder of its sink. An alternative
    for focus is feasible iff its holder can reach focus (alternating cycle).
    Cost O(n * edges + n) and O(edges + n) space, no recursion.
    """
    n = len(rows)
    if type(focus) is not int or not 0 <= focus < n:
        raise ValueError('invalid source')
    if any(type(j) is not int or not 0 <= j < n for row in rows for j in row):
        raise ValueError('unknown sink')
    owner = [-1] * n
    assigned = [-1] * n
    for i in range(n):
        queue = deque([i])
        via = {}
        free = -1
        while queue and free < 0:
            src = queue.popleft()
            for j in rows[src]:
                if j in via:
                    continue
                via[j] = src
                if owner[j] < 0:
                    free = j
                    break
                queue.append(owner[j])
        if free < 0:
            return frozenset()
        while free >= 0:
            src = via[free]
            owner[free] = src
            free, assigned[src] = assigned[src], free

    incoming = [[] for _ in rows]
    for i, row in enumerate(rows):
        for j in row:
            incoming[owner[j]].append(i)
    reached = {focus}
    queue = deque([focus])
    while queue:
        for i in incoming[queue.popleft()]:
            if i not in reached:
                reached.add(i)
                queue.append(i)
    return frozenset(j for j in rows[focus] if owner[j] in reached)


@dataclass(frozen=True)
class Snapshot:
    generation: int
    count: int
    rows: tuple
    types: tuple


def _positive(generation):
    return type(generation) is int and generation > 0


def uses(snapshot, generation, focus):
    """An incomplete snapshot never narrows the possible uses."""
    if (not isinstance(snapshot, Snapshot) or not _positive(generation)
            or not _positive(snapshot.generation) or snapshot.generation != generation
            or not _positive(snapshot.count) or type(snapshot.rows) is not tuple
            or type(snapshot.types) is not tuple or len(snapshot.rows) != len(snapshot.types)
            or any(type(r) is not frozenset for r in snapshot.rows)
            or sum(map(len, snapshot.rows)) != snapshot.count
            or any(type(t) is not int or t not in (RECOVERY, INVENTORY) for t in snapshot.types)):
        return UNKNOWN
    try:
        targets = feasible(snapshot.rows, focus)
    except ValueError:
        return UNKNOWN
    mask = 0
    for j in targets:
        mask |= snapshot.types[j]
    return mask or UNKNOWN


class Slot:
    """One local stream. Both closure and issuance are generation checked.

    Monotone generations from the same authoritative source are required.
    Never reuse the same slot across independent streams or clock domains.
    """
    def __init__(self):
        self._lock = Lock()
        self._generation = 0
        self._open = False
        self._item = None

    def begin(self, generation):
        with self._lock:
            if not _positive(generation) or generation <= self._generation:
                raise ValueError('generation must advance')
            self._generation = generation
            self._open = True
            self._item = None

    def publish(self, generation, mask):
        with self._lock:
            if (not _positive(generation) or self._generation != generation or not self._open
                    or self._item is not None or type(mask) is not int or mask not in (1, 2, 3)):
                return False
            self._item = (mask, perf_counter_ns())
            return True

    def peek(self, generation):
        with self._lock:
            item = self._item if _positive(generation) and self._generation == generation else None
            return item, perf_counter_ns()

    def end(self, generation):
        with self._lock:
            if not _positive(generation) or self._generation != generation or not self._open:
                return False
            self._open = False
            self._item = None
            return True
