"""Conditional handoff at a completed boundary of one trusted serial task.

Both peers must have the same model, task, boundary and trailing three
completions (shorter only at a known start). No rank validates those facts.
The transmitter receives neither the new operation nor a phase label.
"""
from functools import reduce
from operator import or_

from phase_request_graph402 import _check_code


class Suffix:
    """A local codebook for a specific shared suffix, immutable by convention."""

    def __init__(self, table, history):
        if type(history) is not tuple or len(history) > 3:
            raise ValueError("use up to three complete pairs")
        self.ops = tuple(sorted(table.rows[0]))
        states = table.all if len(history) == 3 else {0}
        restart = 0
        for pair in history:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError("invalid pair")
            op, code = pair
            if type(op) is not str or op not in self.ops:
                raise ValueError("invalid operation")
            _check_code(code)
            states = {table.rows[i][op][1].get(code, 0) for i in states}
            restart = table.rows[restart][op][1].get(code, 0)
        self.restart = restart
        self.states = tuple(sorted(states))
        self.index = {i: k for k, i in enumerate(self.states)}
        self.answers = {i: tuple(table.rows[i][op][0] for op in self.ops)
                        for i in self.states}
        self.vectors = tuple(sorted(set(self.answers.values())))
        self.rank = {v: k for k, v in enumerate(self.vectors)}
        self.width = (len(self.states) - 1).bit_length()
        self.next_width = (len(self.vectors) - 1).bit_length()

    def encode(self, state, *, once=False):
        if type(state) is not int or state not in self.index:
            raise ValueError("state incompatible with suffix")
        return self.rank[self.answers[state]] if once else self.index[state]

    @staticmethod
    def _checked(k, size):
        if type(k) is not int or not 0 <= k < size:
            raise ValueError("invalid local index")
        return k

    def restore(self, k):
        return self.states[self._checked(k, len(self.states))]

    def answer(self, k, op):
        """Decode a vector rank. This is only valid for the next operation."""
        return self.vectors[self._checked(k, len(self.vectors))][self.ops.index(op)]

    def union(self, op, bit=None, *, once=False):
        """No extra message, or the low bit of a state or answer rank."""
        j = self.ops.index(op)
        if bit is not None:
            self._checked(bit, min(2, len(self.vectors if once else self.states)))
        return reduce(or_, (v[j] for i, v in self.answers.items()
                            if bit is None or self.encode(i, once=once) % 2 == bit))
