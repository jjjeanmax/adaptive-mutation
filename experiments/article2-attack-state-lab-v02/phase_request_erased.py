"""Passive experiment with missing *requests*, not missing fields.

One instance of Stream per verified, serial task generation. A trusted
sequence begins at zero. No output is retroactively created for a gap.
Optional totals are disjoint joint counts for the gap alone, available
before issue. Counter provenance and stream binding are caller obligations.
"""
from dataclasses import dataclass

from phase_request_boundary import Boundary, m

ANY = (1 << (2 + 2 * len(m.OPS))) - 4  # excludes start and unused bit


@dataclass(frozen=True)
class _Gap:
    counts: tuple
    width: int  # number of visible history columns, possibly truncated


def _gap(n, totals):
    width = min(n, m.DEPTH)
    if totals is None:
        return (ANY,) * width
    if not n:
        raise ValueError("totals supplied without a gap")
    counts = {}
    for op, success, amount in totals:
        i = m._index(op)
        if type(success) is not bool or type(amount) is not int or amount <= 0:
            raise ValueError("invalid bucket")
        index = 2 + 2*i + int(success)
        if index in counts:
            raise ValueError("duplicate bucket")
        counts[index] = amount
    if sum(counts.values()) != n:
        raise ValueError("incomplete or overlapping totals")
    return (_Gap(tuple(sorted(counts.items())), width),)


def _trim(history):
    remaining = m.DEPTH
    for item in history:
        if not remaining:
            return
        if isinstance(item, _Gap):
            width = min(remaining, item.width)
            # A clipped gap has inequality constraints, never invented totals.
            yield _Gap(item.counts, width)
            remaining -= width
        else:
            yield item
            remaining -= 1


def _constraints(columns, offset, gap):
    """Emit one allowed-position mask per depth, without guessing order.

    For each symbol the j-th bitset tracks rows with >= j occurrences in
    the scanned prefix of this gap (j starts at one). A row never re-enters
    the running intersection. Thus permutations cannot multiply support.
    """
    seen = {key: [0] * limit for key, limit in gap.counts if limit < gap.width}
    for depth in range(offset, offset + gap.width):
        column = columns[depth]
        allowed = 0
        for key, _ in gap.counts:
            hit = column[key]
            if key not in seen:
                allowed |= hit
                continue
            levels = seen[key]
            allowed |= hit & ~levels[-1]
            for j in range(len(levels)-1, 0, -1):
                levels[j] |= hit & levels[j-1]
            levels[0] |= hit
        yield allowed


def _rare(guard, group, rows):
    sources = set()
    phases = 0
    for i, mask in zip(m._members(group), rows):
        for q, labels in enumerate(guard.base._indexes[i].labels):
            if mask & labels:
                phases |= 1 << q
                if phases.bit_count() > 1:
                    return 0
        sources.update(guard.sources[i][j] for j in m._members(mask))
    return phases if len(sources) >= 2 else 0


def _lookup(guard, group, history):
    if not any(isinstance(v, _Gap) for v in history):
        return guard.lookup(group, history)[1]
    guard.lookup(group, ())  # ensure the root for this operation is built
    node = guard.roots[group]
    if node is None:
        return m.ALL
    for item in history:
        if node.pure:
            break
        if isinstance(item, _Gap):
            filters = [_constraints(guard.base._indexes[i].columns, node.depth, item)
                       for i in m._members(group)]
            for valid in zip(*filters, strict=True):
                rows = tuple(bits & mask for bits, mask in zip(node.rows, valid))
                nxt = guard._node(group, node.depth+1, rows)
                if nxt is None:
                    return node.answer | _rare(guard, group, rows)
                node = nxt
                if node.pure:
                    return node.answer
        else:
            nxt = guard._step(node, item)
            if nxt is None:
                return node.answer | guard._rare(node, item)
            node = nxt
    return node.answer


class Stream:
    def __init__(self, boundary: Boundary):
        self._guard = boundary.guard
        self._history = (m.START,)
        self._next = 0
        self._pending = None

    def issue(self, number, method, op, *, totals=None):
        """Return a phase bitset. totals contains (op, status == 200, count)."""
        if self._pending is not None:
            raise ValueError("previous request still pending")
        if type(number) is not int or number < self._next:
            raise ValueError("invalid or repeated sequence number")
        group = m.choices(method, op)
        gap = _gap(number - self._next, totals)
        history = tuple(_trim(gap + self._history)) if gap else self._history
        result = _lookup(self._guard, group, history)
        self._history, self._next, self._pending = history, number+1, group
        return result

    def finish(self, status, *, confirmed=None):
        group = self._pending
        if group is None:
            raise ValueError("no request pending")
        if confirmed is not None:
            if type(confirmed) is not int or confirmed <= 0 or confirmed & ~group:
                raise ValueError("contradictory confirmation")
            group = confirmed
        self._history = tuple(_trim((m.symbols(group, status),) + self._history))
        self._pending = None
