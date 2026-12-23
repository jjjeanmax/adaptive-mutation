"""Passive reservation evidence on one trusted monotonic clock per organization.

A ticket may cover many attempts. A reservation line, in contrast, is issued
once only. This class never translates cancellations or absences into incidents.
"""
from collections import defaultdict
from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    key: tuple
    line: str
    ticket: str
    target: str
    start: int
    end: int
    received: int
    ref: str
    revoked: bool = False


class Book:
    """Append-only received prefix. Late records cannot restore a retired line."""

    def __init__(self):
        self.by_key = defaultdict(dict)
        self.by_line = defaultdict(dict)
        self.seen = set()
        self.last = -1
        self.cut = -1

    def add(self, event):
        e = event
        if not (isinstance(e, Entry) and type(e.key) is tuple and e.key
                and all(type(x) is str and x.strip() for x in
                        (*e.key, e.line, e.ticket, e.target, e.ref))
                and all(type(x) is int for x in (e.start, e.end, e.received))
                and 0 <= e.start <= e.received and e.start < e.end
                and type(e.revoked) is bool and e.ref not in self.seen
                and max(self.last, self.cut) <= e.received):
            raise ValueError('invalid reservation or receipt chronology')
        self.seen.add(e.ref)
        self.last = e.received
        self.by_key[e.key][e.ref] = e
        self.by_line[e.line][e.ref] = e

    def at(self, key, tick, *, before, max_age):
        """Read only a fully installed prefix for the query. No retroactive cuts."""
        if not (type(tick) is int and tick > self.last and tick >= self.cut and type(before) is int
                and 0 <= before <= tick and type(max_age) is int and max_age > 0):
            raise ValueError('invalid reservation cut')
        self.cut = tick
        events = self.by_key.get(key, {})
        if not events:
            return None, 'missing_reservation', ()
        refs = set(events)
        for e in events.values():
            refs.update(self.by_line[e.line])
        refs = tuple(sorted(refs))
        if any(e.revoked for e in events.values()):
            return None, 'withdrawn_reservation', refs
        if len(events) != 1:
            return None, 'conflicting_reservation', refs
        e, = events.values()
        if len(refs) != 1:
            return None, 'shared_or_retired_line', refs
        if e.received >= before or tick >= min(e.end, e.start + max_age):
            return None, 'reservation_outside_window', refs
        return e, 'current_reservation', refs
