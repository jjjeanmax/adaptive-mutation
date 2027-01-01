"""Passive prefix observer when one current task binding can be confirmed.

Two serial lanes, zero status visibility and complete ordered registrations
and returns. A lane identifier for a return reveals no binding to an earlier
request. The optional current binding is used for readout only.
"""
from functools import lru_cache

from phase_prepared440 import OPS, Alternatives
from phase_retirement442b import ConsistentRetirement


class Prefix:
    def __init__(self, model):
        if not isinstance(model, ConsistentRetirement):
            raise ValueError('expected retirement model')

        @lru_cache(maxsize=16384)
        def prepare(history):
            past = tuple((op, None) for (op, _), _ in history)
            flag = bool(history) and history[-1][0][1]
            return tuple(model.answer(past, op, flag) for op in OPS)
        self.prepare = prepare
        self.stream = Alternatives(self)

    def issue(self, op):
        """One mask per possible current lane. Zero denotes a busy lane."""
        first = second = 0
        for a, b in self.stream.issue(op):
            first |= a
            second |= b
        if not first | second:
            raise ValueError('no free lane')
        return first, second

    def registered(self, compatible):
        # A constant placeholder on both sides disables matching on status.
        if self.stream.pending is None or type(compatible) is not bool:
            raise ValueError('invalid registration')
        self.stream.pending = (self.stream.pending, compatible)
        self.stream.registered(200, True)

    def returned(self, line):
        self.stream.returned(line, 200)

    def check_end(self):
        if self.stream.pending is not None or any(a or b for _, _, a, b in self.stream.states):
            raise ValueError('missing completion')
