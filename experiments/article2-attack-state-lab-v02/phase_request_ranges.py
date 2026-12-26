"""Passive request inference retaining method and service after object loss.

A range covers every capped distinct-object count consistent with a run.
Cross-run dependencies are relaxed. The resulting union is a statistical
forecast over cells, not a certificate of the true phase. A fully lost row
disables this additional path for the rest of the affected lineage.
"""
from itertools import product
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, Query, decide
from phase_request_indexed import Observer as Indexed
from phase_request_series import CAP, WIDTH, advance


def include(values, value):
    return values if len(values) >= CAP else values | {value}


class Run(NamedTuple):
    method: int
    length: int = 0
    hosts: frozenset = frozenset()
    known: frozenset = frozenset()
    hidden: int = 0

    def add(self, host, resource):
        known = self.known if resource is None else include(self.known, (host, resource))
        return Run(self.method, min(CAP, self.length+1), include(self.hosts, host),
                   known, min(CAP, self.hidden + (resource is None)))

    def options(self):
        # Even if the object is missing, each distinct service contributes
        # at least one pair. A hidden object can coincide with a later one.
        unseen = self.hosts.difference(h for h, obj in self.known)
        lower = min(CAP, len(self.known) + len(unseen))
        upper = min(CAP, len(self.known) + self.hidden)
        return tuple((self.method, self.length, n, len(self.hosts))
                     for n in range(lower, upper+1))


class Reading(NamedTuple):
    query: Query
    service: int
    at: int


class Path(NamedTuple):
    tail: tuple = ()
    changes: tuple = ()
    first: int | None = None
    diverse: bool = False
    last: int | None = None
    since: int = 0
    end: int = 0

    def append(self, item):
        q, host, at = item
        method = int(q.method == 'POST')
        first = host if self.first is None else self.first
        changes, since = self.changes, at
        if self.tail and self.tail[-1].method == method:
            tail, run = self.tail[:-1], self.tail[-1]
            if at - self.end <= LIMIT:
                since = self.since
        else:
            tail, run = self.tail[1-WIDTH:], Run(method)
            if self.tail:
                changes = (*changes, int(self.last != host))[1-WIDTH:]
        return Path((*tail, run.add(host, q.resource)), changes, first,
                    self.diverse or host != first, host, since, at)

    def inputs(self):
        for rows in product(*(run.options() for run in self.tail)):
            spans = tuple(w for w in (3, 2) if w <= len(rows))
            one = ((rows[-1:], ()),) if rows[-1][-1] >= 2 else ()
            yield (tuple((rows[-w:], self.changes[1-w:]) for w in spans) + one,
                   tuple((rows[-w:], ()) for w in spans) + one)


START = frozenset((Path(),))


def forecast(backup, limits, past, item, flags):
    primary, parent = backup.primary, backup.parent
    result = 0
    for previous in past:
        path = previous.append(item)
        for joint, plain in path.inputs():
            key = next((k for k in joint if k in primary.base), None)
            if key is not None:
                rows = (primary.detail.get((key, flag), primary.base[key]) for flag in flags)
                cut = primary.cutoff
            else:
                table = parent.tables[1]
                rows = (next((table[k] for k in plain if k in table), ()),)
                cut = parent.thresholds[1]
            for counts in rows:
                bit = decide(counts, cut).phases
                if bit == ALL or (bit != 1 and not path.diverse):
                    return ALL
                result |= bit
                if bit > 1 and path.end - path.since >= limits[bit.bit_length()-2]:
                    result |= 1 | ((bit << 1) & ALL)
    return result or ALL


class Observer(Indexed):
    """Three existing outputs followed by range union, active-only and any refinement."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.range_paths = {}
        self.hidden = {}
        self.readings = {}

    def _stop(self):
        self.range_paths.clear()
        self.hidden.clear()
        self.readings.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        values = super().begin(tick, calls, complete=complete)
        return values if self.valid else ((ALL,)*6,) * len(values)

    def _estimate(self, item):
        prior = super()._estimate(item)
        req, name, obj, method = item.query
        chosen = prior[-1]
        unchanged = (*prior, chosen, chosen, chosen)
        if req in self.missing:
            hint = self.hints.get(req)
            if hint is None:
                self.readings[req] = None
                return unchanged
            obj, method, host = None, hint.method, hint.service
        else:
            host = item.service
        row = Reading(Query(req, name, obj, method), host, self.last)
        self.readings[req] = row
        paths = self.range_paths.get(name)
        hidden = self.hidden.get(name)
        if not paths or not hidden:
            return unchanged
        # Count membership comes from fully observed closed rows only.
        # The current repeat hint is relative to a shorter sensor window.
        known = self.counts.get(name, {})
        if obj is not None and (host, obj) in known:
            flags = (True,)
        elif host in hidden or (obj is None and any(h == host for h, _ in known)):
            flags = (False, True)
        else:
            flags = (False,)
        union = forecast(self.backup, self.limits, paths, row, flags)
        refined = union if union.bit_count() == 1 and chosen & union else chosen
        active = refined if refined != 1 else chosen
        return (*prior, union, active, refined)

    def finish(self, links):
        pending = self.pending
        if not super().finish(links):
            return False
        before = {x.query.request: x.query.before for x in pending}
        groups, targets = {}, set()
        for link in links:
            key = before[link.request]
            groups.setdefault(key, []).append((self.readings.pop(link.request), link))
            if link.after != key:
                targets.add(link.after)
        for name in groups.keys() - targets:
            paths = self.range_paths.pop(name, START)
            hidden = self.hidden.pop(name, set())
            while name in groups:
                group = tuple(groups[name])
                if paths and all(row is not None for row, _ in group):
                    step = advance(paths, group)
                    if step is not None:
                        after, paths = step
                        hidden.update(row.service for row, _ in group if row.query.resource is None)
                    else:
                        paths = None
                else:
                    paths = None
                if not paths:
                    # Do not let an overflow or complete loss in the extra
                    # view invalidate existing answers, or restart at rekey.
                    hidden.clear()
                    after = next((link.after for _, link in group if link.after != name), name)
                if after == name:
                    break
                name = after
            self.range_paths[name], self.hidden[name] = paths, hidden
        return True
