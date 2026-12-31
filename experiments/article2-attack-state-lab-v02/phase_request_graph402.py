"""Streaming estimator from observed transitions of a labelled training graph.

A vertex is a phase, operation and completion. Project candidate vertices to
phase masks *before* using the completion of this call. No role, wall clock,
duration, script position or phase indicator is observed during inference.
Assumes two serial lanes, every issue and return in order, restart on error.
"""
from functools import lru_cache

OPS = frozenset("GDCRXOHJ")
ALL = 63
START = None


def _check_op(op):
    if type(op) is not str or op not in OPS:
        raise ValueError("invalid operation")


def _check_code(code):
    if code is not None and (type(code) is not int or not (code == 0 or 100 <= code < 600)):
        raise ValueError("invalid completion")


class Training:
    def __init__(self):
        self.edges = set()
        self.vertices = set()

    def add(self, previous, current, *, initial=False):
        if type(current) is not tuple or len(current) != 3:
            raise ValueError("invalid training vertex")
        q, op, code = current
        _check_op(op)
        _check_code(code)
        if type(q) is not int or not 0 <= q < 6 or code is None:
            raise ValueError("missing training label or response")
        if previous is not None and previous not in self.vertices:
            raise ValueError("predecessor not seen")
        self.vertices.add(current)
        if previous is not None and not initial:
            self.edges.add((previous, current))
        if initial:
            self.edges.add((START, current))
        return current

    def freeze(self, *, phase_memory=True):
        return Graph(self.vertices, self.edges, phase_memory)


class Graph:
    def __init__(self, vertices, edges, phase_memory):
        if not vertices:
            raise ValueError("empty graph")
        index, by_op = {}, {}
        for v in vertices:
            by_op.setdefault(v[1], set()).add(v)
        for u, v in edges:
            key = u if phase_memory or u is START else u[1:]
            index.setdefault((key, v[1]), set()).add(v)
        empty = frozenset()

        @lru_cache(maxsize=8192)
        def predict(state, op):
            _check_op(op)
            dest = set()
            if state is START:
                dest.update(index.get((START, op), ()))
            else:
                for u in state:
                    key = u if phase_memory else u[1:]
                    dest.update(index.get((key, op), ()))
            mask = 0
            for q, _, _ in dest:
                mask |= 1 << q
            return mask or ALL, frozenset(dest)

        @lru_cache(maxsize=8192)
        def finish(dest, op, code):
            _check_code(code)
            valid = frozenset(v for v in dest if code is None or v[2] == code)
            if valid:
                return valid, False
            return frozenset(v for v in by_op.get(op, empty)
                             if code is None or v[2] == code), True

        self.predict = predict
        self.finish = finish


class Parallel:
    """Track joint assignments and both graph states. No cross-lane recombination."""
    def __init__(self, graph, *, limit=2048):
        if type(limit) is not int or limit <= 0:
            raise ValueError("invalid state limit")
        self.graph = graph
        self.paths = {((START, START), (None, None))}
        self.limit = limit
        self.pending = None
        self.peak = 1
        self.recovered = 0

    def issue(self, op, *, starts=(False, False)):
        if self.pending is not None or type(starts) is not tuple or len(starts) != 2 or any(
                type(x) is not bool for x in starts):
            raise ValueError("bad issue or boundary")
        _check_op(op)
        next_paths = []
        masks = [0, 0]
        for states, waiting in self.paths:
            for lane, blocked in enumerate(waiting):
                if blocked is not None:
                    continue
                state = START if starts[lane] else states[lane]
                mask, dest = self.graph.predict(state, op)
                masks[lane] |= mask
                next_paths.append((states, waiting, lane, dest))
        if not next_paths or len(next_paths) > self.limit:
            raise ValueError("inconsistent concurrency or resource bound")
        self.pending = op, next_paths
        return tuple(masks)

    def observe(self, code):
        if self.pending is None:
            raise ValueError("no open call")
        _check_code(code)
        op, choices = self.pending
        updated = set()
        for state, waiting, lane, dest in choices:
            item = (op, code, dest)
            updated.add((state, (waiting[0], item) if lane else (item, waiting[1])))
        self.pending = None
        self.paths = updated
        self.peak = max(self.peak, len(updated))

    def returned(self, lane, code):
        if self.pending is not None or type(lane) is not int or lane not in (0, 1):
            raise ValueError("invalid lane or sequence")
        _check_code(code)
        updated = set()
        recovered = False
        for states, waiting in self.paths:
            item = waiting[lane]
            if item is None:
                continue
            op, logged, dest = item
            if logged is not None and code is not None and code != logged:
                continue
            v, reset = self.graph.finish(dest, op, code if code is not None else logged)
            recovered |= reset
            pair = (states[0], v) if lane else (v, states[1])
            rest = (waiting[0], None) if lane else (None, waiting[1])
            updated.add((pair, rest))
        if not updated:
            raise ValueError("no compatible return")
        self.recovered += int(recovered)
        self.paths = updated


def refine(base, graph):
    """Only specialize an existing ambiguous set when the graph gives a subset."""
    if any(type(x) is not int or not 0 < x <= ALL for x in (base, graph)):
        raise ValueError("invalid phase set")
    return graph if (graph & base) == graph else base
