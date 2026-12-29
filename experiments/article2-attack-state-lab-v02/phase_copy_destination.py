"""Passive two-recipient prediction before a complete copy.

One serialized worker per lane. Trusted owner correspondence and exclusive
control of its open handles are external assumptions. Neither a matching
destination nor an allowed data transfer implies a benign phase.
"""
from typing import NamedTuple

LIMIT_NS = 250_000_000


class Binding(NamedTuple):
    lane: str
    generation: int
    source: str
    edition: str


class Object(NamedTuple):
    volume: int
    index: int


class Reservation(NamedTuple):
    work: Binding
    recipient: str
    target: Object
    seen: int


class Reading(NamedTuple):
    work: Binding
    handle: Object
    seen: int


class Forecast(NamedTuple):
    recipient: str | None
    reason: str


def _nat(x):
    return type(x) is int and x >= 0


def _work(v):
    return (type(v) is Binding and _nat(v.generation) and v.generation > 0
            and all(type(x) is str and x for x in (v.lane, v.source, v.edition)))


def _identity(x):
    return type(x) is Object and all(_nat(i) and i > 0 for i in x)


class CopyObserver:
    """No state inherited from the preceding generation, even on a missing input.

    The caller supplies monotonically ordered ns on one local clock. A fresh
    Reading is required on recheck. Never use a receipt after the handle was
    replaced or released. recency is measured from the generation start.
    """
    def __init__(self):
        self.current = None
        self.last = -1
        self.start = -1
        self.output = Forecast(None, 'not_started')

    def begin(self, work, at):
        self.output = Forecast(None, 'unconfirmed')
        if (not _work(work) or not _nat(at) or at <= self.last
                or self.current is not None and
                (self.current.lane != work.lane or work.generation <= self.current.generation)):
            raise ValueError('bad enrollment')
        self.current = work
        self.start = self.last = at

    def _emit(self, recipient, reason):
        self.output = Forecast(recipient, reason)
        return self.output

    def observe(self, opening, orders, at):
        self.output = Forecast(None, 'unconfirmed')
        if self.current is None or not _nat(at) or at <= self.last:
            raise ValueError('invalid observation order')
        last, self.last = self.last, at
        if at-self.start >= LIMIT_NS:
            return self._emit(None, 'expired')
        if (type(opening) is not Reading or not _work(opening.work)
                or opening.work != self.current or not _identity(opening.handle)
                or not _nat(opening.seen) or not last < opening.seen < at):
            return self._emit(None, 'invalid_opening')
        if type(orders) is not tuple or len(orders) != 2:
            return self._emit(None, 'missing')
        for r in orders:
            if (type(r) is not Reservation or not _work(r.work)
                    or r.work != self.current or type(r.recipient) is not str
                    or not r.recipient or not _identity(r.target)
                    or not _nat(r.seen) or not self.start < r.seen < at):
                return self._emit(None, 'invalid_source')
        if orders[0].recipient == orders[1].recipient or orders[0].target == orders[1].target:
            return self._emit(None, 'collision')
        found = [x.recipient for x in orders if x.target == opening.handle]
        if len(found) != 1:
            return self._emit(None, 'unmatched')
        return self._emit(found[0], 'observed')


def admissible(mask, forecast, approved):
    """Only restore the routine possibility for a witnessed approved destination."""
    if type(mask) is not int or not 1 <= mask <= 63:
        raise ValueError('bad phase mask')
    if (type(forecast) is Forecast and forecast.reason == 'observed'
            and type(forecast.recipient) is str and forecast.recipient
            and type(approved) is frozenset and forecast.recipient in approved):
        return mask | 1
    return mask
