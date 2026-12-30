"""Passive context at first observation. No case verdicts or task IDs in paths.

Use a separate instance for each stream. All cases sharing a timestamp must
be submitted in the same call. This is a risk feature, never a phase label.
"""
from collections import defaultdict, deque
from math import isfinite

from phase_case_activity import Signal


class PathHistory:
    """Last two successive distinct groups in [now - horizon, now).

    Symbols are observed category/detector pairs. A group is the union
    at a tick, so there is no invented ordering of simultaneous signals.
    IDs are join keys only. Repeated groups refresh their expiry time.
    """

    def __init__(self, horizon=86_400_000_000):
        if type(horizon) is not int or horizon <= 0:
            raise ValueError("positive horizon required")
        self.horizon = horizon
        self._states = {}
        self._expiry = deque()
        self._last = -1

    def batch(self, at, events, *, retain=True):
        if (type(at) is not int or at <= self._last or type(retain) is not bool
                or type(events) is not tuple or not events):
            raise ValueError("need a strictly increasing nonempty batch")
        pending = defaultdict(set)
        for e in events:
            if (type(e) is not Signal or type(e.org) is not int or e.org < 0
                    or type(e.signature) is not tuple or not e.signature
                    or type(e.objects) is not tuple):
                raise ValueError("bad signal")
            symbols = set()
            for row in e.signature:
                if type(row) is not tuple or len(row) != 6 or not all(type(x) is str for x in row):
                    raise ValueError("bad signature")
                symbols.add(row[:2])
            for obj in e.objects:
                if (type(obj) is not tuple or len(obj) != 2 or not all(
                        type(x) is str and x.strip() for x in obj)):
                    raise ValueError("bad object")
                pending[e.org, obj].update(symbols)
            if len(set(e.objects)) != len(e.objects):
                raise ValueError("duplicate object")

        cutoff = at - self.horizon
        while self._expiry and self._expiry[0][0] < cutoff:
            t, key = self._expiry.popleft()
            state = self._states.get(key)
            if state and state[0][0] == t:
                state.popleft()
                if not state:
                    del self._states[key]

        snapshots = []
        for e in events:
            traces = set()
            for obj in e.objects:
                state = self._states.get((e.org, obj))
                if state:
                    traces.add((obj[0], tuple(group for _, group in state)))
            snapshots.append(tuple(sorted(traces)))
        if retain:
            for key, values in pending.items():
                group = tuple(sorted(values))
                state = self._states.setdefault(key, deque(maxlen=2))
                if state and state[-1][1] == group:
                    state.pop()
                state.append((at, group))
                self._expiry.append((at, key))
        self._last = at
        return snapshots


def augment(event, baseline, traces, *, ordered):
    """Same features in both arms except for the order of previous groups."""
    if type(ordered) is not bool:
        raise ValueError("specify order")
    current = tuple(sorted({r[:2] for r in event.signature}))
    paths = sorted({(kind, path if ordered else tuple(sorted(path))) for kind, path in traces})
    return (*baseline, *((7, k, seq) for k, seq in paths),
            *((8, k, seq, current) for k, seq in paths))


class PastBins:
    """Shrink the observed frequency in 20 bins toward the original score.

    Only previously issued scores are used. The caller supplies reference
    feedback in time order, before any strictly later query.
    """

    def __init__(self):
        self._bins = [[0, 0] for _ in range(20)]
        self._review = self._query = -1

    def _index(self, p):
        if type(p) not in (int, float) or not isfinite(p) or not 0 <= p <= 1:
            raise ValueError("invalid probability")
        return min(19, int(p * 20))

    def predict(self, at, p):
        if type(at) is not int or at < 0 or at <= self._review or at < self._query:
            raise ValueError("invalid time")
        n, hits = self._bins[self._index(p)]
        self._query = at
        return (hits + 20 * p) / (n + 20) if n else p

    def receive(self, at, issued, p, y):
        if (type(at) is not int or type(issued) is not int or not 0 <= issued < at
                or at < self._review or at < self._query or type(y) is not bool):
            raise ValueError("invalid feedback")
        row = self._bins[self._index(p)]
        row[0] += 1
        row[1] += int(y)
        self._review = at
