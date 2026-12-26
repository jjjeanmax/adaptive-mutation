"""Passive two-read diagnostic for trusted finite computations.

The caller supplies an exhaustive evaluation of the same immutable, pure
selector the executor uses. No callables, query strings, roles or labels enter
the observer. A functional dependency is not an incident classification.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_once import Work, valid


class Contract(NamedTuple):
    first: Work
    request: str
    service: int
    prescribed: tuple
    received: int
    expires: int


class Grid(NamedTuple):
    first: Work
    request: str
    service: int
    cells: tuple
    received: int


class Finding(NamedTuple):
    global_inputs: int = -1   # 1=planner, 2=catalogue, 3=both, 0=neither
    local_inputs: int = -1
    matches: bool | None = None
    phases: int = ALL


def _number(v):
    return type(v) is int and 0 <= v < 4


def _grid(values):
    return type(values) is tuple and len(values) == 16 and all(map(_number, values))


def _link(first, rid, svc):
    return (valid(first) and key(rid) and rid != first.request
            and type(svc) is int and svc >= 0 and svc != first.service)


class Dependence:
    """One-use certificate of the argument of a second, different service.

    Compile after enrollment but before seeing either operand. Consumption
    requires the independently bound first response and the actual argument
    of the second call. A stale, untrusted or inconsistent record yields an
    unknown diagnostic. Never infer intent from agreement or disagreement.
    """

    __slots__ = ('_ready',)

    def __init__(self, contract, grid, opened, cut, *, verified=False):
        self._ready = None
        if not (verified is True and type(contract) is Contract and type(grid) is Grid
                and _link(*contract[:3]) and _link(*grid[:3]) and contract[:3] == grid[:3]
                and _grid(contract.prescribed) and _grid(grid.cells)
                and all(type(t) is int for t in (opened, cut, contract.received,
                                                  contract.expires, grid.received))
                and 0 <= opened <= min(contract.received, grid.received)
                and max(contract.received, grid.received) < cut < min(contract.expires, opened+LIMIT)):
            return
        data = grid.cells
        # A nonconstant column witnesses planner influence, and a
        # nonconstant row witnesses catalogue influence.
        x_moves = tuple(len(set(data[y::4])) > 1 for y in range(4))
        y_moves = tuple(len(set(data[x:x+4])) > 1 for x in range(0,16,4))
        inputs = int(any(x_moves)) | (int(any(y_moves)) << 1)
        self._ready = (contract, grid, opened, cut, inputs,
                       x_moves, y_moves, data == contract.prescribed)

    def take(self, first, second, planner, response, arrived, at, phases, *, current=False):
        cert, self._ready = self._ready, None
        if cert is None:
            return Finding()
        plan, grid, opened, cut, inputs, x_moves, y_moves, match = cert
        if not (current is True and valid(first) and valid(second) and first == plan.first
                and first[:3] == second[:3] and second.request == plan.request
                and second.service == plan.service and _number(planner) and _number(response)
                and type(phases) is int and 1 <= phases <= ALL
                and type(arrived) is int and type(at) is int
                and opened <= arrived < at and cut < at < min(plan.expires, opened+LIMIT)
                and grid.cells[4*planner+response] == second.resource):
            return Finding()
        local = int(x_moves[response]) | (int(y_moves[planner]) << 1)
        return Finding(inputs, local, match, phases)
