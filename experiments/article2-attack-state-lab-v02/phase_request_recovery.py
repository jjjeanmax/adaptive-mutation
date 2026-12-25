"""Passive request inference with marked missing fields, no missing identities.

A Missing retains only the server request ID and its entry key. Each group
still needs its completion mark and all server links. This estimates a union
of *model outputs*, not a guarantee that the true phase is in the result.
"""
from typing import NamedTuple

import phase_request_series as series
from phase_request_history import ALL, Query, decide, key
from phase_request_recurrence import Model
from phase_request_series_boundary import History


class Missing(NamedTuple):
    request: str
    before: str


class Tail(NamedTuple):
    history: History = History()
    # -1 means no gap. Three changes erase the affected run.
    changes: int = -1

    def append(self, item):
        if item.service is None:
            return Tail(History(), 0)
        h = self.history.append(item)
        n = self.changes
        if n >= 0 and self.history.last is not None:
            n = min(3, n + int(self.history.state.tail[-1].method != h.state.tail[-1].method))
        return Tail(h, n)


FRESH = frozenset((Tail(),))


def expanded(first):
    """The oldest retained run may have started before the first intact call."""
    method, length, objects, hosts = first
    for a in range(length, series.CAP + 1):
        for b in range(objects, a + 1):
            for c in range(hosts, b + 1):
                yield (method, a, b, c)


class Receiver(series.Observer):
    """Retain positive evidence of recurrence across gaps in a serial lineage."""

    def __init__(self, original, model, *, early=True):
        super().__init__(original)
        if type(model) is not Model or type(early) is not bool:
            raise ValueError('bad receiver')
        self.fitted = model
        self.early = early
        self.paths = {}
        self.objects = {}
        self.hosts = {}
        self.missing = set()
        self.longer = {}
        if early:
            for runs, edges in model.base:
                if len(runs) == 3:
                    short = runs[1:], edges[1:]
                    self.longer.setdefault(short, []).append((runs, edges))

    def _stop(self):
        self.paths.clear()
        self.objects.clear()
        self.hosts.clear()
        self.missing.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        if type(calls) is not tuple or not 1 <= len(calls) <= 4096:
            return (ALL,) * len(super().begin(tick, calls, complete=False))
        self.missing.clear()
        records = []
        for field in calls:
            if type(field) is Missing:
                if not key(field.request) or not key(field.before):
                    self._stop()
                    return (ALL,) * len(calls)
                self.missing.add(field.request)
                # The inherited stream validator checks aliases, group size
                # and uniqueness. The neutral fields never enter inference.
                field = series.Intake(Query(field.request, field.before, 0, 'GET'), 0)
            records.append(field)
        values = super().begin(tick, tuple(records), complete=complete)
        return values if self.valid else (ALL,) * len(values)

    def _partial(self, tail, repeats, diverse):
        # With one or two method changes, only the oldest retained
        # run is truncated. Every boundary between known runs is intact.
        keys = tail.history.inputs()[0]
        runs, edges = keys[0]
        fallback = next((k for k in keys[1:] if k in self.fitted.base), None)
        union = 0
        for first in expanded(runs[0]):
            cell = (first, *runs[1:]), edges
            chosen = cell if cell in self.fitted.base else fallback
            if chosen is None:
                return ALL
            # One change can conceal a third run. Include every supported
            # deeper match as well as the no-match fallback above.
            for k in (chosen, *self.longer.get(cell, ())):
                for repeat in repeats:
                    counts = self.fitted.detail.get((k, repeat), self.fitted.base[k])
                    mask = decide(counts, self.fitted.cutoff).phases
                    if mask == ALL or (mask != 1 and not diverse):
                        return ALL
                    union |= mask
        return union

    def _estimate(self, item):
        if item.query.request in self.missing:
            return ALL
        name = item.query.before
        known = (item.service, item.query.resource) in self.objects.get(name, ())
        diverse = any(h != item.service for h in self.hosts.get(name, ()))
        union = 0
        for old in self.paths.get(name, FRESH):
            tail = old.append(item)
            h, n = tail
            if n < 0:
                union |= self.fitted.infer(h, known)
            elif n == 0 or (not self.early and n < 3):
                return ALL
            else:
                repeats = (True,) if known else (False, True)
                if n < 3:
                    union |= self._partial(tail, repeats, diverse)
                else:
                    # Diversity before the gap is still evidence. Without
                    # it the model widens any non-routine output to ALL.
                    h = h._replace(state=h.state._replace(diverse=diverse))
                    for repeat in repeats:
                        union |= self.fitted.infer(h, repeat)
            if union == ALL:
                break
        return union

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        calls = {c.query.request: c for c in pending}
        groups, targets = {}, set()
        for link in links:
            call = calls[link.request]
            name = call.query.before
            if link.request in self.missing:
                call = call._replace(service=None)
            groups.setdefault(name, []).append((call, link))
            if link.after != name:
                targets.add(link.after)
        for name in groups.keys() - targets:
            paths = self.paths.pop(name, FRESH)
            objects = self.objects.pop(name, set())
            hosts = self.hosts.pop(name, set())
            while name in groups:
                group = groups[name]
                step = series.advance(paths, tuple(group))
                if step is None:
                    return self._stop()
                for call, _ in group:
                    if call.service is not None:
                        objects.add((call.service, call.query.resource))
                        if len(hosts) < 2:
                            hosts.add(call.service)
                after, paths = step
                if after == name:
                    break
                name = after
            self.paths[name], self.objects[name], self.hosts[name] = paths, objects, hosts
        self.missing.clear()
        return True
