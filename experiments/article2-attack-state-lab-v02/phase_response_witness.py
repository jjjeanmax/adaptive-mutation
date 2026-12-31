"""Passive state recovery from a coarsened completion on the same lane.

A symbol is an index in a fixed, shared per-operation codebook. Binding,
origin authentication and message transport are obligations of the caller.
No authority, attribution or error-correcting capability is implied.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_channel import column, m
from phase_response_branches import ResponseBranches


class Binding(NamedTuple):
    version: int
    lane: int
    job: int


class Witness(NamedTuple):
    key: Binding
    number: int
    op: str
    binary: bool
    symbol: int


def _check(key, number):
    if (type(key) is not Binding or any(type(x) is not int or x <= 0 for x in key)
            or type(number) is not int or number < 0):
        raise ValueError("unbound source or invalid ordinal")


class Completion:
    def __init__(self, source, table):
        self.model = model = ResponseBranches(source, table)

        @lru_cache(maxsize=4096)
        def advance(pending, col, choices):
            if len(choices) == 1:
                return model.advance(pending, col, choices[0])
            return frozenset().union(*(model.advance(pending, col, c) for c in choices))

        self._advance = advance

    def pack(self, key, number, method, op, status, *, binary=False):
        _check(key, number)
        col = column(method, op)
        if status is None or type(binary) is not bool:
            raise ValueError("a completed response is required")
        representative = self.model.normalize(col, status)
        symbol = int(status == 200) if binary else self.model.options[col].index(representative)
        return Witness(key, number, op, binary, symbol)

    def decode(self, key, number, col, status, witness):
        options = self.model.options[col]
        regular = self.model.normalize(col, status)
        if witness is None:
            return options if regular is None else (regular,)
        if (type(witness) is not Witness or type(witness.binary) is not bool
                or type(witness.symbol) is not int or type(witness.op) is not str):
            raise ValueError("invalid witness")
        _check(witness.key, witness.number)
        if (witness.key != key or witness.number != number or
                witness.op != m.OPS[col]):
            raise ValueError("stale or foreign witness")
        s = witness.symbol
        if not 0 <= s < (2 if witness.binary else len(options)):
            raise ValueError("invalid class")
        subset = (tuple(c for c in options if (c == 200) == bool(s))
                  if witness.binary else (options[s],))
        if regular is None:
            return subset
        if regular not in subset:
            raise ValueError("inconsistent records")
        return (regular,)

    def stream(self, key):
        _check(key, 0)
        return _Line(self, key)


class _Line:
    def __init__(self, model, key):
        self._key = key
        self._model = model
        self._states = model.model.initial
        self._pending = None
        self._number = 0

    def issue(self, number, method, op):
        if self._pending is not None or type(number) is not int or number != self._number:
            raise ValueError("busy, repeated or missing call")
        col = column(method, op)
        mask, state = self._model.model.predict(self._states, col)
        self._pending = state, col
        return mask

    def finish(self, status=None, witness=None):
        if self._pending is None:
            raise ValueError("no open call")
        pending, col = self._pending
        try:
            choices = self._model.decode(self._key, self._number, col, status, witness)
        except ValueError:
            # Close the disputed response as fully unknown. No later retry
            # can overwrite the history of this or a different request.
            self._states = self._model.model.advance(pending, col, None)
            self._pending = None
            self._number += 1
            raise
        self._states = self._model._advance(pending, col, choices)
        self._pending = None
        self._number += 1
