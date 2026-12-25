"""Passive acceptance at executor entry, before a protected computation.

One serial dispatcher and executor per channel. Dispatch numbers must
increase. Registration, service and consumer share one monotonic clock.
The owner supplies actual entry, current binding and cancellation. This
does not authenticate a sender or establish the purpose of a request.
"""
from time import perf_counter_ns
from typing import NamedTuple

from phase_request_history import ALL, LIMIT


class Invocation(NamedTuple):
    attempt: int
    generation: int
    call: int


class Offer(NamedTuple):
    binding: Invocation
    opened: int
    issued: int
    mask: int


def valid(binding):
    return (type(binding) is Invocation and
            all(type(x) is int and x>0 for x in binding))


class LocalEntry:
    """One destructive read per current attempt, including rejected offers."""

    __slots__ = ('_last','_pending','_latest','_valid')

    def __init__(self):
        self._last = 0
        self._pending = None
        self._latest = 0
        self._valid = True

    def cancel(self):
        self._pending = None

    def arm(self, current, offer, arrived):
        if (not self._valid or self._pending is not None or not valid(current)
                or current.attempt<=self._last or current.generation<self._latest):
            self._valid = False
            self.cancel()
            return False
        self._last = current.attempt
        self._latest = current.generation
        if not (type(offer) is Offer and valid(offer.binding) and offer.binding==current
                and type(offer.mask) is int and 1<=offer.mask<=ALL
                and type(offer.opened) is type(offer.issued) is type(arrived) is int
                and 0<=offer.opened<=offer.issued<=arrived<offer.opened+LIMIT):
            return False
        self._pending = (offer,arrived)
        return True

    def take(self, current, started, *, live):
        pair,self._pending = self._pending,None
        if pair is None or live is not True:
            return ALL
        offer,arrived = pair
        if not (valid(current) and current==offer.binding and type(started) is int
                and arrived<=started<=perf_counter_ns()<offer.opened+LIMIT):
            return ALL
        return offer.mask
