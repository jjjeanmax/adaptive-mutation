"""Passive prefix check for exactly two bound clients and their direct service.

Each instance covers a single observation epoch. Both producers use the same
time axis, count from the same origin and exclude the cut itself. The check
may withhold an early refinement, never add a phase or extend its deadline.
"""
from typing import NamedTuple
from phase_request_summary import valid
from phase_request_wake import MS, UNKNOWN


class Count(NamedTuple):
    through: int
    count: int
    arrived: int


class Balance:
    def __init__(self):
        self.last = -1
        self.cut = -1
        self.counts = (0, 0, 0)
        self.matched = False
        self.valid = True

    def publish(self, now, clients, service):
        self.matched = False
        if not self.valid or type(now) is not int or now < self.last:
            self.valid = False
            return
        self.last = now
        if clients is None or service is None:
            return
        if not (type(clients) is tuple and len(clients) == 2
                and all(valid(p, now) for p in clients)
                and type(service) is Count and all(type(x) is int for x in service)
                and self.cut < service.through <= service.arrived <= now
                and all(p.through == service.through for p in clients)):
            self.valid = False
            return
        totals = (clients[0].count, clients[1].count, service.count)
        if any(a < b for a, b in zip(totals, self.counts)):
            self.valid = False
            return
        self.cut = service.through
        self.counts = totals
        self.matched = sum(totals[:2]) == service.count

    def filter(self, now, baseline, proposed):
        if type(now) is not int or now < self.last:
            self.valid = False
            return UNKNOWN
        self.last = now
        if proposed == baseline or proposed == UNKNOWN:
            return proposed
        if (self.valid and self.matched and now-self.cut < 50*MS
                and proposed in (0, 1)):
            return proposed
        return UNKNOWN
