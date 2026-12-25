"""Passive per-lineage service comparisons. No current response or policy.

Retain the frozen three-series observer for validation and comparison.
Each additional history couples the service changes to its own permutation.
The controller is not called. This is a measurement-only interface.
"""
from types import MappingProxyType
from typing import NamedTuple

import phase_request_series as series
from phase_request_history import ALL, MIN_SUPPORT, decide

VIEWS = ('joint', 'initial', 'boundary')
NAMES = (*VIEWS, 'previous')


class Estimate(NamedTuple):
    joint: int = ALL
    initial: int = ALL
    boundary: int = ALL
    previous: int = ALL


class History(NamedTuple):
    state: series.State = series.State()
    last: int | None = None
    changes: tuple = ()

    def append(self, item):
        step = self.state.append(item)
        changes = self.changes
        if self.last is not None and step.tail[-1].method != self.state.tail[-1].method:
            changes = (*changes, int(self.last != item.service))[-2:]
        return History(step, item.service, changes)

    def inputs(self):
        full = tuple((s.method, s.length, series.count(s.resources), series.count(s.hosts))
                     for s in self.state.tail)
        spans = tuple(width for width in (3, 2) if len(full) >= width)
        plain = tuple((full[-w:], ()) for w in spans)
        crossed = tuple((full[-w:], self.changes[1-w:]) for w in spans)
        one = ((full[-1:], ()),) if full and full[-1][-1] >= 2 else ()
        return crossed + one, plain + one, crossed


def valid_key(k, view):
    if (type(k) is not tuple or len(k) != 2 or
            type(k[0]) is not tuple or type(k[1]) is not tuple):
        return False
    runs, edges = k
    if len(runs) == 1:
        row = runs[0]
        if type(row) is not tuple or len(row) != 4 or type(row[0]) is not int:
            return False
        return (view != 'boundary' and not edges and
                series.supported_key((row, (1-row[0], 1, 1, 1)), 4) and row[3] >= 2)
    return (series.supported_key(runs, 4) and
            len(edges) == (0 if view == 'initial' else len(runs)-1) and
            all(type(edge) is int and edge in (0,1) for edge in edges))


class Model:
    def __init__(self, tables, thresholds):
        if len(tables) != len(VIEWS) or len(thresholds) != len(VIEWS):
            raise ValueError('incomplete views')
        for view, tab, cut in zip(VIEWS, tables, thresholds):
            if (type(cut) is not int or not 500000 <= cut <= 1000001 or
                    not all(valid_key(k, view) and type(v) is tuple and len(v) == 6 and
                            all(type(n) is int and n >= 0 for n in v) and sum(v) >= MIN_SUPPORT
                            for k, v in tab.items())):
                raise ValueError('invalid model')
        self.tables = tuple(MappingProxyType(dict(t)) for t in tables)
        self.thresholds = tuple(thresholds)

    def cells(self, history):
        return tuple(next((tab[k] for k in keys if k in tab), ())
                     for keys, tab in zip(history.inputs(), self.tables))

    def infer(self, history):
        results = []
        for freq, cut in zip(self.cells(history), self.thresholds):
            mask = decide(freq, cut).phases
            results.append(mask if history.state.diverse or mask == 1 else ALL)
        return tuple(results)


FRESH = frozenset((History(),))


class Observer:
    """The original observer enforces complete groups, fresh keys and unique paths."""
    def __init__(self, model):
        old, new = model
        if type(new) is not Model:
            raise ValueError('expected a fitted service model')
        self.previous = series.Observer(old)
        self.model = new
        self.histories = {}
        self.valid = True

    def _stop(self):
        self.valid = False
        self.histories.clear()
        return False

    def begin(self, tick, calls, *, complete):
        if self.valid:
            old = self.previous.begin(tick, calls, complete=complete)
        if not self.valid or not self.previous.valid:
            self._stop()
            return (Estimate(),) * (len(calls) if type(calls) is tuple else 1)
        out = []
        for call, base in zip(calls, old):
            fields = [0]*len(VIEWS)
            for history in self.histories.get(call.query.before, FRESH):
                for i, mask in enumerate(self.model.infer(history.append(call))):
                    fields[i] |= mask
            out.append(Estimate(*fields, base.guarded))
        return tuple(out)

    def finish(self, links):
        pending = self.previous.pending
        if not self.valid or not self.previous.finish(links):
            return self._stop()
        items = {call.query.request:call for call in pending}
        groups, targets = {}, set()
        for link in links:
            call = items[link.request]
            old = call.query.before
            groups.setdefault(old, []).append((call, link))
            if link.after != old:
                targets.add(link.after)
        # Each component has already passed the cycle/fork/merge checks.
        for key in groups.keys() - targets:
            states = self.histories.pop(key, FRESH)
            while key in groups:
                step = series.advance(states, tuple(groups[key]))
                if step is None:
                    return self._stop()
                after, states = step
                if after == key:
                    break
                key = after
            self.histories[key] = states
        return True
