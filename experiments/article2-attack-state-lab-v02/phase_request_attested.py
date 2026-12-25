"""Passive research estimates conditional on previously closed checks.

One trusted task lineage per namespace. Use Corroborated with a new 168
observer. Check is a secondary observation, never an authorization. The
adapter must authenticate its source and supply the whole closed group.
"""
from typing import NamedTuple

from phase_request_history import ALL, Query, key
from phase_request_series import advance
from phase_request_recovery import Missing
from phase_request_continuity import Observer


class Check(NamedTuple):
    request: str
    before: str
    after: str
    service: int
    received: int
    success: bool


class Estimate(NamedTuple):
    base: int = ALL
    routine: int = ALL
    after: int = ALL
    conditional: int = ALL
    robust: int = ALL


class Entry(NamedTuple):
    query: Query
    service: int | None
    bit: bool | None


class Window(NamedTuple):
    rows: tuple = ()
    first: int | None = None
    diverse: bool = False

    def append(self, item):
        # Drop opaque identifiers. Retain equality only on service and object.
        s = item.service
        row = (s, item.query.resource, item.query.method, item.bit)
        return Window((*self.rows[-11:], row), s if self.first is None else self.first,
                      self.diverse or (s is not None and self.first not in (None, s)))

    def propose(self, item, bits):
        quiet = (bits.count(True) >= 2 and
                 not any(a is False and b is False for a, b in zip(bits, bits[1:])))
        if quiet:
            return 1
        if not self.diverse or item.query.method != 'GET' or True not in bits:
            return 0
        end = len(bits) - bits[::-1].index(True)
        if end < 4 or bits[end-4:end] != (False, False, False, True):
            return 0
        obj = self.rows[end-1][1]
        if any(s != item.service or o != obj or m != 'POST'
               for s, o, m, _ in self.rows[end-4:end]):
            return 0
        if any(s != item.service or m != 'GET' for s, _, m, _ in self.rows[end:]):
            return 0
        return 1 << 3

    def accepts_flip(self, item, bits, proposed):
        return all(self.propose(item, bits[:i] + (not b,) + bits[i+1:]) == proposed
                   for i, b in enumerate(bits) if b is not None)


START = frozenset((Window(),))


def refine(paths, item, bound):
    untouched = Estimate(*(bound,) * 5)
    if type(item) is Missing or bound.bit_count() < 2:
        return untouched
    chosen = 0
    stable = True
    for path in paths:
        bits = tuple(row[3] for row in path.rows)
        candidate = path.propose(item, bits)
        if not candidate & bound or (chosen and chosen != candidate):
            return untouched
        chosen = candidate
        stable = stable and path.accepts_flip(item, bits, chosen)
    if not chosen:
        return untouched
    return Estimate(bound, chosen if chosen == 1 else bound,
                    chosen if chosen == 8 else bound, chosen, chosen if stable else bound)


def index(checks):
    if type(checks) is not tuple or len(checks) > 4096:
        return {}
    out = {}
    for c in checks:
        if type(c) is not Check or not key(c.request):
            return {}
        out[c.request] = None if c.request in out else c
    return out


def match(tick, check, item, link):
    if (check is None or not key(check.before) or not key(check.after) or
            type(check.service) is not int or type(check.received) is not int or
            type(check.success) is not bool or not 0 <= check.received <= tick or
            check.service != item.service or check.before != item.query.before or
            check.after != link.after or check.request != item.query.request):
        return None
    return check.success


class Channel:
    """For validated streams only. Also supports replay of frozen 168 masks."""
    def __init__(self):
        self.paths = {}
        self.valid = True

    def stop(self):
        self.paths.clear()
        self.valid = False
        return False

    def predict(self, calls, baseline):
        if not self.valid:
            return (Estimate(),) * len(calls)
        return tuple(Estimate() if type(c) is Missing else
                     refine(self.paths.get(c.query.before, START), c, b)
                     for c, b in zip(calls, baseline, strict=True))

    def commit(self, tick, calls, links, checks):
        if not self.valid:
            return False
        # The primary observer has already checked links, uniqueness, group
        # completeness, retired keys, chain length and absence of joins.
        registry = index(checks)
        requests = {c.request if type(c) is Missing else c.query.request: c for c in calls}
        groups, targets = {}, set()
        for link in links:
            item = requests[link.request]
            if type(item) is Missing:
                entry = Entry(Query(item.request, item.before, 0, 'GET'), None, None)
            else:
                bit = match(tick, registry.get(link.request), item, link)
                entry = Entry(item.query, item.service, bit)
            name = entry.query.before
            groups.setdefault(name, []).append((entry, link))
            if link.after != name:
                targets.add(link.after)
        visited = 0
        for name in groups.keys() - targets:
            past = self.paths.pop(name, START)
            while name in groups:
                visited += 1
                step = advance(past, tuple(groups[name]))
                if step is None:
                    return self.stop()
                after, past = step
                if after == name:
                    break
                name = after
            self.paths[name] = past
        if visited != len(groups):
            return self.stop()
        return True


class Corroborated:
    """Owns the primary observer. No current response can affect begin()."""
    def __init__(self, base):
        if type(base) is not Observer or not base.valid or base.last != -1:
            raise ValueError('fresh 168 observer required')
        self._base = base
        self._history = Channel()
        self._calls = None

    @property
    def valid(self):
        return self._base.valid and self._history.valid

    def begin(self, tick, calls, *, complete):
        estimates = self._base.begin(tick, calls, complete=complete)
        if not self.valid:
            self._history.stop()
            self._calls = None
            return (Estimate(),) * len(estimates)
        self._calls = calls
        return self._history.predict(calls, tuple(e.chosen for e in estimates))

    def finish(self, links, checks=()):
        calls, self._calls = self._calls, None
        if not self._base.finish(links) or calls is None:
            return self._history.stop()
        if not self._history.commit(self._base.last, calls, links, checks):
            return self._base._stop()
        return True
