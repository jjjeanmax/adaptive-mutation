"""Passive two-line inference with ambiguous assignments and response loss.

Assumes complete, ordered issues and serial returns. Only completion *codes*
can be missing. Each return identifies a stable anonymous line. Discard the
instance after any invalid input. No current owner, clock feature or action.
"""
from functools import lru_cache

from phase_request_channel import column, m
from phase_request_predecessor import alternatives


ARMS = ('raw', 'paths', 'rank', 'safe', 'best_raw', 'joint')


def _replace(pair, lane, value):
    return (pair[0], value) if lane else (value, pair[1])


class Kernel:
    """Immutable transition rules shared across records, with bounded caches."""

    def __init__(self, model, edges):
        self.edges = frozenset(edges)
        if any(type(e) is not tuple or len(e) != 2 or
               any(type(op) is not str or op not in m.OPS for op in e)
               for e in self.edges):
            raise ValueError('invalid training transition')
        self.initial = model.initial

        @lru_cache(maxsize=8192)
        def predict(states, col):
            # For a fixed allocation all hidden response variants have the
            # same operation sequence. Never combine histories across lines.
            op = m.OPS[col]
            union = corrected = 0
            extra = None
            for state in states:
                mask, _ = model.predict(frozenset((state,)), col)
                previous = state[2][:2]
                union |= mask
                corrected |= alternatives(mask, op, previous)[-1]
                step = int(bool(previous) and (previous[0], op) not in self.edges)
                if extra is not None and step != extra:
                    raise ValueError('mixed operation histories')
                extra = step
            if not union:
                raise ValueError('empty state')
            return union, corrected, extra

        @lru_cache(maxsize=8192)
        def advance(states, col, status):
            _, pending = model.predict(states, col)
            return model.advance(pending, col, model.normalize(col, status))

        self.predict = predict
        self.advance = advance


class Joint:
    """Keep costlier states until the actual return rules them out."""

    def __init__(self, kernel, limit=16384):
        if type(limit) is not int or limit < 1:
            raise ValueError('invalid state limit')
        self.kernel = kernel
        self.limit = limit
        self.paths = {((kernel.initial,)*2, (None, None)): 0}
        self.proposals = None
        self.clock = -1
        self.peak = 1

    def _time(self, t):
        if self.proposals is not None or type(t) is not int or t <= self.clock:
            raise ValueError('missing completion observation or unordered event')
        self.clock = t

    def _store(self, paths):
        if not paths or len(paths) > self.limit:
            raise ValueError('inconsistent stream or joint capacity exceeded')
        self.peak = max(self.peak, len(paths))
        self.paths = paths

    def issue_at(self, t, method, op):
        col = column(method, op)
        self._time(t)
        raw, paths, rank, best_raw = ([0, 0] for _ in range(4))
        minima = [float('inf')]*2
        proposals = []
        for (pair, busy), cost in self.paths.items():
            for lane in (0, 1):
                if busy[lane] is not None:
                    continue
                plain, refined, step = self.kernel.predict(pair[lane], col)
                total = cost + step
                proposals.append((pair, busy, lane, total))
                raw[lane] |= plain
                paths[lane] |= refined
                if total < minima[lane]:
                    minima[lane] = total
                    rank[lane] = best_raw[lane] = 0
                if total == minima[lane]:
                    rank[lane] |= refined
                    best_raw[lane] |= plain
        if not proposals:
            raise ValueError('no free line')
        self.proposals = col, proposals
        safe = tuple(a | (b & 1) for a, b in zip(rank, paths))
        joint = tuple(a if c == min(minima) else 0 for a, c in zip(rank, minima))
        return tuple(raw), tuple(paths), tuple(rank), safe, tuple(best_raw), joint

    def observe(self, status):
        if self.proposals is None:
            raise ValueError('no issue')
        if status is not None:
            m._check_status(status)
        col, proposals = self.proposals
        result = {}
        for pair, busy, lane, cost in proposals:
            key = pair, _replace(busy, lane, (col, status))
            if cost < result.get(key, cost + 1):
                result[key] = cost
        self._store(result)
        self.proposals = None

    def returned(self, t, lane, status):
        if type(lane) is not int or lane not in (0, 1):
            raise ValueError('invalid anonymous line')
        if status is not None:
            m._check_status(status)
        self._time(t)
        result = {}
        for (pair, busy), cost in self.paths.items():
            if busy[lane] is None:
                continue
            col, server = busy[lane]
            # Test equality before reducing to response classes.
            if server is not None and status is not None and server != status:
                continue
            code = server if server is not None else status
            states = self.kernel.advance(pair[lane], col, code)
            key = _replace(pair, lane, states), _replace(busy, lane, None)
            if cost < result.get(key, cost + 1):
                result[key] = cost
        self._store(result)
