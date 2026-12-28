"""Passive prefix test for a receiver computing a positive cumulative total.

One instance of the host adapter per authenticated serialized stream. The
adapter owns uniqueness, the current object version, deadlines, clock and
complete ordered delivery ledger. A clean prefix can support a routine
explanation. Neither a requirement nor a missing requirement is a phase.
"""
from typing import NamedTuple

LIMIT = 250_000_000
UNKNOWN, NEEDED, SATISFIED = range(3)


class Scope(NamedTuple):
    session: str
    task: str
    attempt: str
    resource: str
    version: str
    receiver: str


class Order(NamedTuple):
    scope: Scope
    target: int
    # Positive contributions in order, repeated parts allowed.
    parts: tuple
    received: int
    expires: int


class Prefix(NamedTuple):
    scope: Scope
    count: int
    last: str
    lower: int
    upper: int
    through: int
    received: int


class Request(NamedTuple):
    scope: Scope
    position: int  # one-based ordinal, independent of the part number
    previous: str
    token: str
    part: int
    at: int


class Decision(NamedTuple):
    need: int
    phases: int


def natural(x):
    return type(x) is int and x >= 0


def name(x):
    return type(x) is str and bool(x.strip())


def matches(scope, expected):
    return type(scope) is Scope and all(map(name, scope)) and scope == expected


def eligible(record, request, order):
    if (type(record) is not Prefix or not matches(record.scope, request.scope)
            or not natural(record.count) or record.count != request.position-1
            or type(record.last) is not str or record.last != request.previous
            or not natural(record.lower) or not natural(record.upper)
            or not record.count <= record.lower <= record.upper
            or not natural(record.through) or not natural(record.received)
            or not order.received <= record.through <= record.received < request.at
            or request.at-record.through > LIMIT):
        return False
    return bool(record.count) or record.upper == 0


def evaluate(mask, request, order, receiver, ledger):
    """Two interval observations about the same completed prefix, before issue.

    Intersect only when both can be true. Never consult a current outcome,
    advance the receiver or turn absence of evidence into an incident.
    """
    if not natural(mask) or not 1 <= mask <= 63:
        return Decision(UNKNOWN, 63)
    unsure = Decision(UNKNOWN, mask)
    if (type(request) is not Request or type(request.scope) is not Scope
            or not all(map(name, request.scope)) or not natural(request.at)
            or not name(request.token) or type(request.previous) is not str
            or not natural(request.position) or not request.position
            or (request.previous != '' if request.position == 1
                else not name(request.previous))
            or request.token == request.previous or not natural(request.part)
            or type(order) is not Order or not matches(order.scope, request.scope)
            or not natural(order.target) or not order.target
            or type(order.parts) is not tuple or not all(map(natural, order.parts))
            or request.position > len(order.parts)
            or order.parts[request.position-1] != request.part
            or not natural(order.received) or not natural(order.expires)
            or not order.received < request.at < order.expires
            or not eligible(receiver, request, order)
            or not eligible(ledger, request, order)):
        return unsure
    low = max(receiver.lower, ledger.lower)
    high = min(receiver.upper, ledger.upper)
    if low > high:
        return unsure
    if high < order.target:
        return Decision(NEEDED, mask | 1)
    if low >= order.target:
        return Decision(SATISFIED, mask)
    return unsure
