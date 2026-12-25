"""Passive request phases from the structure of runs of equal methods.

The caller supplies anonymised service and object numbers, scoped to one
trusted observation period. Never feed an incident label or an outcome.
Inputs are a complete timestamp group. Only the server can assert that a
rotation closes a serial lineage. Keys never appear in the model features.
"""
from collections import defaultdict
from types import MappingProxyType
from typing import NamedTuple

from phase_request_history import ALL, MIN_SUPPORT, Query, decide, key, query_ok

WIDTH = 3
CAP = 4
HISTORY_LIMIT = 256
VIEWS = ('services', 'objects', 'methods')
NAMES = ('guarded', *VIEWS)


class Intake(NamedTuple):
    query: Query
    service: int


class Link(NamedTuple):
    request: str
    after: str


class Estimate(NamedTuple):
    guarded: int = ALL
    services: int = ALL
    objects: int = ALL
    methods: int = ALL


def admit(values, item):
    # The exact members cease to matter once a counter is saturated.
    if values == () or item in values:
        return values
    return () if len(values) + 1 == CAP else values | {item}


def count(values):
    return len(values) if values else CAP


class Series(NamedTuple):
    method: int
    length: int
    hosts: frozenset | tuple
    resources: frozenset | tuple


class State(NamedTuple):
    tail: tuple = ()
    first: int | None = None
    diverse: bool = False

    def append(self, item):
        query, host = item
        method = int(query.method == 'POST')
        obj = (host, query.resource)
        first = host if self.first is None else self.first
        if self.tail and self.tail[-1].method == method:
            z = self.tail[-1]
            next_run = Series(method, min(z.length + 1, CAP),
                              admit(z.hosts, host), admit(z.resources, obj))
            tail = self.tail[:-1]
        else:
            next_run = Series(method, 1, frozenset((host,)), frozenset((obj,)))
            tail = self.tail[-(WIDTH-1):]
        return State(tail + (next_run,), first, self.diverse or first != host)

    def inputs(self):
        full = tuple((s.method, s.length, count(s.resources), count(s.hosts))
                     for s in self.tail)
        return tuple(tuple(tuple(z[:n] for z in full[-width:])
                           for width in (3, 2) if len(full) >= width)
                     for n in (4, 3, 2))


def supported_key(k, width):
    if type(k) is not tuple or len(k) not in (2, 3):
        return False
    last = -1
    for part in k:
        if (type(part) is not tuple or len(part) != width or
                not all(type(v) is int for v in part) or
                part[0] not in (0, 1) or part[0] == last or
                not all(1 <= v <= CAP for v in part[1:]) or
                tuple(sorted(part[1:], reverse=True)) != part[1:]):
            return False
        last = part[0]
    return True


class Model:
    def __init__(self, tables, thresholds):
        if len(tables) != len(VIEWS) or len(thresholds) != len(VIEWS):
            raise ValueError('invalid views')
        for table, cut, width in zip(tables, thresholds, (4, 3, 2)):
            if (type(cut) is not int or not 500000 <= cut <= 1000001 or
                    not all(supported_key(k, width) and type(v) is tuple and len(v) == 6
                            and all(type(n) is int and n >= 0 for n in v)
                            and sum(v) >= MIN_SUPPORT for k, v in table.items())):
                raise ValueError('invalid model')
        self.tables = tuple(MappingProxyType(dict(t)) for t in tables)
        self.thresholds = tuple(thresholds)

    def cells(self, state):
        return tuple(next((tab[k] for k in keys if k in tab), ())
                     for tab, keys in zip(self.tables, state.inputs()))

    def infer(self, state):
        masks = tuple(decide(cell, threshold).phases
                      for cell, threshold in zip(self.cells(state), self.thresholds))
        primary = masks[0] if state.diverse or masks[0] == 1 else ALL
        return Estimate(primary, *masks)


def advance(prior, group):
    """group is a tuple of (Intake, Link) with one common old key."""
    old = group[0][0].query.before
    changed = [pair for pair in group if pair[1].after != old]
    if len(changed) > 1:
        return None
    if changed:
        # The old key is retired by the transition. Nothing on that key
        # can follow it, irrespective of how records were serialised.
        orders = (tuple(p for p in group if p[1].after == old) + tuple(changed),)
    elif len(group) == 2:
        orders = (group, group[::-1])
    else:
        orders = (group,)
    states = set()
    for order in orders:
        for state in prior:
            for item, _ in order:
                state = state.append(item)
            states.add(state)
            if len(states) > HISTORY_LIMIT:
                return None
    return (changed[0][1].after if changed else old), frozenset(states)


FRESH = frozenset((State(),))


class Observer:
    """One trusted serial stream. An incomplete group ends the observation period."""
    def __init__(self, model):
        if type(model) is not Model:
            raise ValueError('expected a fitted model')
        self.model = model
        self.last = -1
        self.pending = None
        self.valid = True
        self.histories = {}
        self.seen = set()
        self.closed = set()

    def _stop(self):
        self.valid = False
        self.pending = None
        self.histories.clear()
        self.seen.clear()
        self.closed.clear()
        return False

    def _estimate(self, item):
        states = self.histories.get(item.query.before, FRESH)
        if len(states) == 1:
            return self.model.infer(next(iter(states)).append(item))
        mask = [0] * len(NAMES)
        for state in states:
            for i, value in enumerate(self.model.infer(state.append(item))):
                mask[i] |= value
        return Estimate(*mask)

    def begin(self, tick, calls, *, complete):
        valid = (self.valid and self.pending is None and complete is True and
                 type(tick) is int and self.last < tick and type(calls) is tuple and
                 0 < len(calls) <= 4096 and len(calls)+len(self.seen) <= 65536)
        counts = defaultdict(int)
        unique = set()
        if valid:
            for call in calls:
                if (type(call) is not Intake or not query_ok(call.query) or
                        type(call.service) is not int or call.service < 0 or
                        call.query.before in self.closed or call.query.request in self.seen or
                        call.query.request in unique or counts[call.query.before] >= 2):
                    valid = False
                    break
                counts[call.query.before] += 1
                unique.add(call.query.request)
        if not valid:
            self._stop()
            return (Estimate(),) * (len(calls) if type(calls) is tuple else 1)
        self.pending = calls
        self.last = tick
        self.seen.update(unique)
        return tuple(self._estimate(item) for item in calls)

    def finish(self, links):
        if (not self.valid or self.pending is None or type(links) is not tuple or
                len(links) != len(self.pending)):
            return self._stop()
        items = {c.query.request: c for c in self.pending}
        groups = defaultdict(list)
        for link in links:
            if (type(link) is not Link or not key(link.request) or
                    not key(link.after) or link.request not in items):
                return self._stop()
            item = items.pop(link.request)
            groups[item.query.before].append((item, link))
        # A fresh key can itself occur at this timestamp. Its earlier answers
        # stay fixed. Only after every prediction is made does the trusted
        # server link determine the order in which the histories advance.
        parents = {}
        for old, batch in groups.items():
            for _, link in batch:
                after = link.after
                if after != old:
                    if after in parents or after in self.closed or after in self.histories:
                        return self._stop()
                    parents[after] = old
        # Each component must be a chain. advance rejects forks.
        visited = 0
        new = {}
        for old in groups.keys() - parents.keys():
            states = self.histories.get(old, FRESH)
            while old in groups:
                visited += 1
                step = advance(states, tuple(groups[old]))
                if step is None:
                    return self._stop()
                after, states = step
                if old == after:
                    break
                self.closed.add(old)
                self.histories.pop(old, None)
                old = after
            new[old] = states
        if visited != len(groups):
            return self._stop()
        self.histories.update(new)
        self.pending = None
        return True
