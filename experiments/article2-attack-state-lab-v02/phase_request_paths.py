"""Passive two-client replay. No actor, elapsed time or current status at issue.

A complete serial return channel per client is required. At a service event,
issue both conditional estimates. Use their union unless a separate trusted
source identifies the current line. Discard the generation after a gap.
"""
from functools import reduce
from operator import or_
from typing import NamedTuple

import phase_request_marginal as m

ARMS = ("delete", "break", "union", "columns", "restart")
UNKNOWN = (m.ALL,) * len(ARMS)
START = ((0, m.START),)
G = m.symbols(m.choices("GET", "G"), 200)
O = m.symbols(m.OPEN, 200)


class Answer(NamedTuple):
    left: tuple
    right: tuple
    ambiguity: int

    def unbound(self):
        return tuple(a | b or m.ALL for a, b in zip(self.left, self.right))

    def conditional(self, line):
        if type(line) is not int or line not in (0, 1):
            raise ValueError("invalid line")
        row = self[line]
        return row if row[0] else UNKNOWN


STOP = Answer(UNKNOWN, UNKNOWN, 0)
EMPTY = (0,) * len(ARMS)


def _merge(target, pending, left, right, cap):
    # Cartesian completion is unnecessary. Every suffix on either side has
    # a real witness with these same pending codes. Future feasibility only
    # depends on the codes, never on a suffix or a prediction.
    if pending not in target:
        if len(target) >= cap:
            return False
        target[pending] = set(), set()
    a, b = target[pending]
    a.update(left)
    b.update(right)
    return len(a) <= cap and len(b) <= cap


def _project(model, group, current_c, histories):
    if not histories:
        return EMPTY
    values = [tuple(x[1] for x in h) for h in histories]
    lookup = model._lookup
    if len(values) == 1:
        union = columns = delete = cut = lookup(group, values[0])
    else:
        union = reduce(or_, (lookup(group, row) for row in values))
        cols = tuple(reduce(or_, col) for col in zip(*values, strict=True))
        columns = lookup(group, cols)
        unique = [len(set(col)) == 1 for col in zip(*histories, strict=True)]
        stop = unique.index(False) if False in unique else len(unique)
        cut = lookup(group, cols[:stop])
        delete = lookup(group, tuple(v for v, fixed in zip(cols, unique) if fixed))
    clear = current_c and any(v[:2] == (G, O) for v in values)
    return delete, cut, union, columns, union | (2 if clear else 0)


class Paths:
    """One instance per complete capture. Line numbers have no role semantics."""

    def __init__(self, model, *, capacity=256):
        if type(capacity) is not int or not 1 <= capacity <= 256:
            raise ValueError("invalid capacity")
        self.model = model
        self.capacity = capacity
        self.states = {(0, 0): ({START}, {START})}
        self.last = -1
        self.serial = 0
        self.open = None
        self.reason = None

    def stop(self, reason="gap"):
        self.states = {}
        self.open = None
        self.reason = self.reason or reason or "gap"
        return False

    def _advance(self, at):
        if self.reason or self.open is not None or type(at) is not int or at <= self.last:
            return self.stop("order")
        self.last = at
        return True

    def issue(self, at, method, op):
        if not self._advance(at):
            return STOP
        try:
            group = m.choices(method, op)
        except ValueError:
            self.stop("method")
            return STOP
        lines = (set(), set())
        for pending, pair in self.states.items():
            for i in (0, 1):
                if not pending[i]:
                    lines[i].update(pair[i])
        size = max(map(len, lines), default=0)
        if not size:
            self.stop("overlap")
            return STOP
        self.serial += 1
        self.open = group
        return Answer(*(_project(self.model, group, op == "C", h) for h in lines), size)

    def _accept(self, new):
        if not new:
            return self.stop("conflict")
        if any(sum(len(v[k]) for v in new.values()) > self.capacity for k in (0, 1)):
            return self.stop("capacity")
        self.states = new
        return True

    def finish(self, status):
        if self.reason or self.open is None:
            return self.stop("close")
        try:
            entry = (self.serial, m.symbols(self.open, status))
        except ValueError:
            return self.stop("status")
        self.open = None
        mark = status if status is not None else -1
        new = {}
        for (u, v), (left, right) in self.states.items():
            if not u:
                rows = {(entry,) + h[:m.DEPTH-1] for h in left}
                if not _merge(new, (mark, v), rows, right, self.capacity):
                    return self.stop("capacity")
            if not v:
                rows = {(entry,) + h[:m.DEPTH-1] for h in right}
                if not _merge(new, (u, mark), left, rows, self.capacity):
                    return self.stop("capacity")
        return self._accept(new)

    def returned(self, at, line, status):
        if not self._advance(at):
            return False
        if type(line) is not int or line not in (0, 1):
            return self.stop("line")
        try:
            m._check_status(status)
        except ValueError:
            return self.stop("return")
        new = {}
        for codes, pair in self.states.items():
            if codes[line] in (-1, status):
                target = (codes[0], 0) if line else (0, codes[1])
                if not _merge(new, target, *pair, self.capacity):
                    return self.stop("capacity")
        return self._accept(new)
