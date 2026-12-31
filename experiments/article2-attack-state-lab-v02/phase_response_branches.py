"""Passive union over every complete response history on one bound line.

Requires frozen factored outputs and replicated calibration, exact operations
and contiguous ordinals starting at zero. No action or task attribution.
"""
from functools import lru_cache

from phase_request_channel import column, m
from phase_request_exclusions import Context


class ResponseBranches:
    def __init__(self, source, table):
        rows = source.rows
        fast, slow = source.source.fast, source.source.slow
        self.initial = frozenset({(fast[0][0], slow[0][0], (), ('start',), ('start',))})

        # A non-200 code absent from both correction tables cannot be
        # distinguished from any other such code for the same operation.
        codes = {op: {200} for op in m.OPS}
        for _, _, op, status, _ in rows.additions:
            codes[op].add(status)
        for key in table.replicated:
            for event in (key.prior, key.earlier):
                if len(event) == 3 and event[1] is not None:
                    codes[event[0]].add(event[1])
        for group in codes.values():
            for value in group:
                m._check_status(value)
        other = {op: next((i for i in range(100, 600) if i not in group), None)
                 for op, group in codes.items()}
        self.options = tuple(tuple(sorted(codes[op])) + (
            () if other[op] is None else (other[op],)) for op in m.OPS)

        def normalize(col, status):
            if status is not None:
                m._check_status(status)
                op = m.OPS[col]
                return status if status in codes[op] else other[op]
            return None

        @lru_cache(maxsize=4096)
        def predict(states, col):
            op = m.OPS[col]
            method = 1 if m.GET & (1 << col) else 2
            pending = []
            union = 0
            for fine, broad, previous, prior, earlier in states:
                base, depth, refine = rows.exact[fine][col]
                length, q = rows.methods[broad][col]
                raw = refine[q] if q >= 0 and length > depth else base
                adj = raw
                if previous:
                    adj |= rows.additions.get((raw, op, *previous), 0)
                union |= adj | table.replicated.get(Context(op, adj, prior, earlier), 0)
                # The two corrections use different histories. Never feed
                # a replicated answer or a union back into either one.
                pending.append((fine, slow[broad][method], raw, adj, prior))
            return union, tuple(pending)

        options = self.options

        @lru_cache(maxsize=4096)
        def advance(pending, col, status):
            op = m.OPS[col]
            group = options[col] if status is None else (status,)
            return frozenset(
                (fast[fine][2 + 2*col + int(code == 200)], broad,
                 (op, code, raw), (op, code, adj), prior)
                for fine, broad, raw, adj, prior in pending for code in group)

        self.predict, self.advance, self.normalize = predict, advance, normalize

    def stream(self):
        return _BranchStream(self)


class _BranchStream:
    def __init__(self, model):
        self._model = model
        self._states = model.initial
        self._pending = None
        self._next = 0

    @property
    def width(self):
        return len(self._states)

    def issue(self, number, method, op):
        if self._pending is not None or type(number) is not int or number != self._next:
            raise ValueError('expected one consecutive request')
        col = column(method, op)
        mask, pending = self._model.predict(self._states, col)
        self._pending = pending, col
        return mask

    def finish(self, status):
        if self._pending is None:
            raise ValueError('no request')
        pending, col = self._pending
        canonical = self._model.normalize(col, status)
        self._states = self._model.advance(pending, col, canonical)
        self._next += 1
        self._pending = None
