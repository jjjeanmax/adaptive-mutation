"""Passive request routing with optional preparation between sealed groups.

The consumer owns a single serial observer. It registers opaque calls before
the corresponding workload, then supplies the actual live invocation once.
Version objects express local lifetime only. No external liveness claim.
"""
from typing import NamedTuple

from phase_request_conditioned import ServerHistory
from phase_request_history import ALL, Query, query_ok
from phase_request_partial import resolve
from phase_request_prefixes import hypothesis


class Table(NamedTuple):
    resources: frozenset
    masks: tuple


def prepare(model, extra, lane):
    # Current object enters the predictor only by equality with a previous key.
    # A previous service switch is applied separately at observation time.
    rows = lane.history
    seen = frozenset(row[1] for row in rows)
    if not any(row[2] is not None for row in rows[-4:]):
        return Table(seen, (ALL,) * 4)
    fresh = max(seen, default=-1) + 1
    repeat = next(iter(seen))
    return Table(seen, tuple(resolve(model, extra, rows, Query('call','local',obj,method)).guarded
                             for method in ('GET','POST') for obj in (fresh, repeat)))


def lookup(table, last, q, service):
    mask = table.masks[2 * (q.method == 'POST') + int(q.resource in table.resources)]
    if mask in (8, 32) and q.method == 'GET' and last is not None:
        if last[0] != service or last[1] < 4:
            mask |= 3
    return mask


class Receiver:
    """Finish a complete group only after every invocation has been seen."""
    def __init__(self, model, extra, *, prepared):
        if type(prepared) is not bool:
            raise ValueError('boolean preparation mode required')
        self._data = ServerHistory(model, extra)
        self._args = (model, extra)
        self._tables = [Table(frozenset(), (ALL,) * 4)] * 2 if prepared else None
        self._waiting = {}
        self._version = None

    def close(self):
        self._version = None
        self._waiting.clear()
        if self._tables is not None:
            self._tables.clear()
        return self._data.retire()

    def register(self, tick, calls):
        s = self._data
        if (s.reason or s.pending is not None or type(tick) is not int or tick <= s.last
                or type(calls) is not tuple or not 1 <= len(calls) <= 4096
                or len(calls) + len(s.requests) > 65536):
            self.close()
            return None
        for c in calls:
            if (type(c) is not tuple or len(c) != 2 or not query_ok(c[0])
                    or c[0].before in s.closed or c[0].request in s.requests
                    or type(c[1]) is not int or c[1] < 0 or c[0].request in self._waiting):
                self.close()
                return None
            self._waiting[c[0].request] = c
        s.pending = calls
        s.last = tick
        self._version = object()
        return self._version

    def take(self, version, current, service, *, live):
        if (live is not True or version is None or self._version is not version
                or not query_ok(current) or type(service) is not int
                or self._waiting.pop(current.request, None) != (current, service)):
            self.close()
            return ALL
        idx = self._data.links.get(current.before)
        if idx is None:
            return ALL
        lane = self._data.lanes[idx]
        if self._tables is None:
            return hypothesis(*self._args, lane, current.method, current.resource, service)
        return lookup(self._tables[idx], lane.last, current, service)

    def finish(self, version, completions, *, complete):
        if self._waiting or version is None or self._version is not version:
            return self.close()
        self._version = None
        previous = tuple(self._data.lanes)
        if not self._data.finish(completions, complete=complete):
            return self.close()
        if self._tables is not None:
            for i, lane in enumerate(self._data.lanes):
                if lane is not previous[i]:
                    self._tables[i] = prepare(*self._args, lane)
        return True
