"""Passive request inference with a supported fallback and aged phase sets.

One trusted task version per stream. The underlying server must mark every
missing observation and resolve ALL continuation links *after* issue.
No result, phase label, wall time or concurrent call is used as evidence.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT
from phase_request_series import Intake, Query, advance
from phase_request_recovery import Receiver as Conservative
from phase_request_visible import FRESH
from phase_request_visible_ready import Prepared, MAX_PAIRS, MAX_CELLS, include
from phase_request_recurrence import lookup
from phase_request_series_boundary import Model as Parent
from collections import defaultdict


class Forecast(NamedTuple):
    reserve: int = ALL
    history: int = ALL
    chosen: int = ALL


class Backup:
    def __init__(self, primary, parent):
        if type(parent) is not Parent or primary.base != parent.tables[0]:
            raise ValueError('incompatible tables')
        self.primary = primary
        self.parent = parent

    def infer(self, state, repeat):
        m = self.primary
        if lookup(m.base, m.detail, state, repeat):
            # A tie, weak evidence or a failed diversity check is final here.
            return m.infer(state, repeat)
        return self.parent.infer(state)[1]


class Record(NamedTuple):
    query: Query
    at: int
    visible: int
    missing: bool


class Recent(NamedTuple):
    votes: tuple = ()
    method: str = ''
    start: int = 0
    end: int = 0

    def age(self, tick, method):
        if method != self.method or tick - self.end > LIMIT:
            return 0
        return tick - self.start

    def append(self, item):
        votes = (*self.votes[-1:], item.visible)
        if item.missing:
            return self._replace(votes=votes)
        method = item.query.method
        return Recent(votes, method, item.at-self.age(item.at, method), item.at)

    def supports_quiet(self):
        return 1 in self.votes and not any(m > 1 and m.bit_count() == 1 for m in self.votes)


START = frozenset((Recent(),))


def choose(visible, reserve, past, at, method, limits):
    history = reserve
    if visible == 1 and reserve != 1 and all(r.supports_quiet() for r in past):
        history = 1
    chosen = history
    if history > 1 and history.bit_count() == 1:
        limit = limits[history.bit_length()-2]
        if any(r.age(at, method) >= limit for r in past):
            chosen |= 1 | ((history << 1) & ALL)
    return Forecast(reserve, history, chosen)


class Observer(Prepared):
    """Prepare only after all links pass. Limits are durations in nanoseconds."""

    def __init__(self, original, model, parent, limits, *, prepared=True):
        if (type(limits) is not tuple or len(limits) != 5 or
                any(type(v) is not int or v <= 0 for v in limits) or type(prepared) is not bool):
            raise ValueError('bad configuration')
        super().__init__(original, model)
        self.backup = Backup(model, parent)
        self.limits = limits
        self.prepared = prepared
        self.recent = {}
        self.votes = {}

    def _stop(self):
        self.recent.clear()
        self.votes.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        # The base validator sets last=tick only for an accepted full group.
        answers = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return (Forecast(),) * len(answers)
        return answers

    def _pair(self, item):
        bound = Conservative._estimate(self, item)
        if bound.bit_count() == 1:
            return bound, bound
        name = item.query.before
        orderings = self.windows.get(name, FRESH)
        count = self.counts.get(name, {}).get((item.service, item.query.resource), 0)
        candidate = 0
        for window in orderings:
            candidate |= window.infer(self.backup, item, count)
            if candidate.bit_count() != 1 or not candidate & bound:
                return bound, bound
        for window in orderings:
            if len(window.last) < 2 or any(
                window.infer(self.backup, item, count, omit) != candidate for omit in (0, 1)
            ):
                return candidate, bound
        return candidate, candidate

    def _estimate(self, item):
        request, name, _, method = item.query
        if request in self.missing:
            self.votes[request] = ALL
            return Forecast()
        if self.ready.get(name) is not None:
            visible, reserve = super()._estimate(item)
        else:
            visible, reserve = self._pair(item)
        self.votes[request] = visible
        return choose(visible, reserve, self.recent.get(name, START), self.last,
                      method, self.limits)

    def _prepare(self, name):
        # Reuse the equality partition of 167, with our own fallback.
        # The age and prior votes are checked only at actual intake.
        objects = self.objects[name]
        if not self.prepared or len(objects) > MAX_PAIRS:
            return None
        relevant = defaultdict(set)
        for tail in self.paths[name]:
            include(tail.history, relevant)
        for window in self.windows[name]:
            include(window.prefix, relevant)
            for item in window.last:
                relevant[item.service].add(item.query.resource)
        other = {}
        for host, obj in objects:
            if obj not in relevant[host]:
                other[host] = obj
        if 1 + len(other) + sum(1+len(v) for v in relevant.values()) > MAX_CELLS:
            return None

        def answers(host, obj):
            return tuple(self._pair(Intake(Query('unused', name, obj, m), host))
                         for m in ('GET', 'POST'))

        table = {None: {None: answers(max(relevant, default=-1)+1, 0)}}
        for host, items in relevant.items():
            row = {obj: answers(host, obj) for obj in items}
            if host in other:
                row[-1] = answers(host, other[host])
            fresh = 0
            while (host, fresh) in objects:
                fresh += 1
            row[None] = answers(host, fresh)
            table[host] = row
        return table

    def finish(self, links):
        pending, missing = self.pending, self.missing.copy()
        if not super().finish(links):
            return False
        calls = {c.query.request: c for c in pending}
        groups, targets = {}, set()
        for link in links:
            req = link.request
            q = calls[req].query
            stamp = Record(q, self.last, self.votes.pop(req), req in missing)
            groups.setdefault(q.before, []).append((stamp, link))
            if link.after != q.before:
                targets.add(link.after)
        for name in groups.keys() - targets:
            past = self.recent.pop(name, START)
            while name in groups:
                step = advance(past, tuple(groups[name]))
                if step is None:
                    return self._stop()
                after, past = step
                if after == name:
                    break
                name = after
            self.recent[name] = past
        return True
