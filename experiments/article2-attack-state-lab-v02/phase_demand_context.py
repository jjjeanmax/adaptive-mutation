"""Bounds on the use of an in-flight reply in a closed local worker.

The trusted worker reads its own captured context twice, at entry and
at application. No in-task rebinding, outside writers, retries or new
reply types are allowed. A shared reference survives context copying.
The return value concerns an effect on a map, never an attack phase.
"""
from typing import NamedTuple

from phase_demand_use import Slot, Snapshot, CHECK, BOTH, direct


class Route(NamedTuple):
    attempt: object
    entries: tuple  # immutable (demand, priority pair, active) per recipient


class Ledger(NamedTuple):
    attempt: object
    links: tuple  # tuple of immutable sets, one per recipient


class Switch:
    """The dispatcher may select either of two registered routes."""
    __slots__ = ("__options", "__index")

    def __init__(self, initial, alternate):
        self.__options = (initial, alternate)
        self.__index = 0

    @property
    def options(self):
        return self.__options

    @property
    def current(self):
        return self.__options[self.__index]

    def select(self, index):
        if type(index) is not int or index not in (0, 1):
            raise ValueError("unregistered route")
        self.__index = index


class Accumulator:
    """Append-only during one attempt. Replacing the whole ledger is forbidden."""
    __slots__ = ("__current",)

    def __init__(self, ledger):
        self.__current = ledger

    @property
    def current(self):
        return self.__current

    def add(self, recipient, neighbour):
        if (type(recipient) is not int or not 0 <= recipient < 3 or
                type(neighbour) is not int or neighbour < 0):
            raise ValueError("invalid addition")
        old = self.__current
        links = list(old.links)
        links[recipient] = links[recipient] | {neighbour}
        self.__current = Ledger(old.attempt, tuple(links))


def current(handle):
    if type(handle) in (Switch, Accumulator):
        return handle.current
    return handle


def _effect(route, ledger, token, budget, replies):
    if (type(token) is not object or type(route) is not Route or type(ledger) is not Ledger
            or route.attempt is not token or ledger.attempt is not token
            or type(route.entries) is not tuple or len(route.entries) != 3
            or type(ledger.links) is not tuple or len(ledger.links) != 3
            or not all(type(e) is tuple and len(e) == 3 for e in route.entries)
            or not all(type(s) is frozenset for s in ledger.links)):
        return BOTH
    slots = tuple(Slot(w, p, ledger.links[i], a) for i, (w, p, a) in enumerate(route.entries))
    return direct(Snapshot(0, slots, budget, replies), 0)


def instant(route, ledger, token, budget, replies):
    """Point-in-time baseline. A subsequent change can invalidate this answer."""
    return _effect(current(route), current(ledger), token, budget, replies)


def fixed_only(route, ledger, token, budget, replies):
    """Conservative baseline requiring two immutable bindings."""
    return _effect(route, ledger, token, budget, replies)


def reachable(route, ledger, token, budget, replies):
    """Union over reachable effects. Call inside the trusted worker only.

    Once a link exists it cannot become new via an append. A missing
    link may already be present by application time. A different worker
    contract (deletion, unknown reassignment) must yield BOTH upstream.
    """
    routes = route.options if type(route) is Switch else (route,)
    state = current(ledger)
    result = CHECK if type(ledger) is Accumulator else 0
    for option in routes:
        result |= _effect(option, state, token, budget, replies)
        if result == BOTH:
            break
    return result or BOTH
