"""Passive two-request estimates. No policy actions.

Only use Pair when both commands are actually admitted. The opaque handles
are process-local references held by a trusted dispatcher. They do not
authenticate a remote caller. Reusing the request content cannot prove the
binding. A response slot is single-use, including on an invalid observation.
"""
from functools import reduce
from operator import or_
from threading import Lock

from phase_request_graph402 import _check_op
from phase_completion_context445 import RULES

F = RULES.index("forecast")
B = RULES.index("backoff")
METHODS = ("backoff", "forecast", "invariant")
MODES = ("kind", "route", "handle", "missing")


def _lane(line):
    if type(line) is not int or line not in (0, 1):
        raise ValueError("invalid input lane")


def candidates(answer, states, op, other=None):
    """Use only the currently available prefix and received commands.

    The pending request in a state can make a line unavailable. Use the same
    eligible histories for both kinds, even if the second kind was seen first.
    """
    _check_op(op)
    if other is not None:
        _check_op(other)
    result = []
    for line in (0, 1):
        histories = tuple(state[line] for state in states if state[2+line] is None)
        if not histories:
            result.append((0, 0, 0))
            continue
        masks = [answer(h, op) for h in histories]
        b = reduce(or_, (v[B] for v in masks))
        f = reduce(or_, (v[F] for v in masks))
        other_b = b if other is None or op == other else reduce(
            or_, (answer(h, other)[B] for h in histories))
        result.append((b, f, b if b == other_b else f))
    if not any(row[0] for row in result):
        raise ValueError("no available lane")
    return tuple(result)


def _command(command):
    if type(command) is not tuple or len(command) != 2:
        raise ValueError("command shape")
    op, route = command
    _check_op(op)
    if type(route) is not tuple or len(route) != 3 or not all(
            type(s) is str and s for s in route):
        raise ValueError("invalid route")


class Pair:
    """One trusted batch. Each message takes a private delivery slot.

    Worker slots are unrelated to the two origin lanes. A rendezvous occurs
    only when accepting both jobs, never after dispatch. Only the matching
    observation (kind, route or identity) may select a lane.
    """
    def __init__(self, mode, commands, handles, tables):
        if mode not in MODES or len(commands) != 2 or len(handles) != 2:
            raise ValueError("incomplete admission")
        for value in commands:
            _command(value)
        if (handles[0] is handles[1] or
                sum(h is None for h in handles) != int(mode == "missing") or
                any(h is not None and type(h) is not object for h in handles)):
            raise ValueError("untrusted handle")
        if len(tables) != 2:
            raise ValueError("missing table")
        for table in tables:
            if len(table) != 2 or any(len(row) != 3 or any(
                    type(v) is not int or not 1 <= v <= 63 for v in row) for row in table):
                raise ValueError("both lines must be free")
        if commands[0][0] == commands[1][0] and tables[0] != tables[1]:
            raise ValueError("same input, different table")
        self.mode = mode
        self.commands = tuple(commands)
        self.handles = tuple(handles)
        self.tables = tuple(tuple(tuple(row) for row in table) for table in tables)
        self._lock = Lock()
        self._seen = set()

    def accept(self, slot, handle, command):
        _lane(slot)
        _command(command)
        with self._lock:
            if slot in self._seen:
                raise ValueError("repeated slot")
            self._seen.add(slot)
            if type(handle) is not object or handle in self._seen:
                raise ValueError("invalid or repeated request")
            self._seen.add(handle)
        if self.mode == "kind":
            matched = tuple(j for j, c in enumerate(self.commands) if c[0] == command[0])
        elif self.mode == "route":
            matched = tuple(j for j, c in enumerate(self.commands) if c == command)
        else:
            matched = tuple(j for j, h in enumerate(self.handles) if h is handle)
            if matched and self.commands[matched[0]] != command:
                return None
            if not matched:
                if self.mode != "missing" or command not in self.commands:
                    return None
                # A missing association gives no positive evidence for either lane.
                table = self.tables[self.commands.index(command)]
                return table
        if not matched:
            return None
        table = self.tables[matched[0]]
        empty = (0, 0, 0)
        return tuple(table[j] if j in matched else empty for j in (0, 1))
