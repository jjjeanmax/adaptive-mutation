"""Passive assignment under a batch-wide fault assumption.

All legal injections must cover the visible operations. A right vertex
represents a one-use slot, NOT a person, machine, or reusable permission.
These routines do not establish completeness, timing, independence or purpose.
"""
from collections import deque


def allowed(rows):
    """Project all complete injections. Return None if no cover exists.

    Match every left vertex, then find alternating paths and cycles on right
    vertices. An edge can replace a matched edge if its target reaches either
    the displaced slot (cycle) or a free slot (path). See Tassa, arXiv:1107.4711.
    This small-group implementation uses reverse searches, not a linear SCC pass.
    """
    rows = tuple(frozenset(r) for r in rows)
    owner = {}
    selected = {}
    for start in range(len(rows)):
        pending = deque([start])
        prev = {}
        while pending:
            i = pending.popleft()
            for v in rows[i]:
                if v in prev:
                    continue
                prev[v] = i
                if v in owner:
                    pending.append(owner[v])
                    continue
                while True:
                    j = prev[v]
                    owner[v] = j
                    old = selected.get(j)
                    selected[j] = v
                    if j == start:
                        break
                    v = old
                break
            else:
                continue
            break
        else:
            return None
    reverse = {}
    for i, row in enumerate(rows):
        for v in row:
            reverse.setdefault(v, set()).add(selected[i])

    def ancestors(ends):
        seen = set(ends)
        pending = list(seen)
        while pending:
            for v in reverse[pending.pop()]:
                if v not in seen:
                    seen.add(v)
                    pending.append(v)
        return seen

    free = ancestors(reverse.keys() - owner.keys())
    return tuple(row & (free | ancestors((selected[i],))) for i,row in enumerate(rows))


def project(worlds, rule='shared'):
    """A world is one immutable set of constraints on the entire batch.

    'separate' ignores exclusivity, 'mixed' forgets that all rows must share
    a fault domain. These two controls relax the set of feasible assignments.
    """
    if rule not in ('shared','mixed','separate') or not worlds or not worlds[0]:
        raise ValueError('invalid assignment profile')
    if any(len(w) != len(worlds[0]) for w in worlds):
        raise ValueError('different populations')
    if rule == 'shared':
        possible = [p for w in worlds if (p := allowed(w)) is not None]
        if not possible:
            return None
    else:
        possible = worlds
    rows = tuple(frozenset().union(*options) for options in zip(*possible,strict=True))
    return allowed(rows) if rule == 'mixed' else rows
