"""Local read-only handoff for a trusted, serial task generation.

A separate dispatcher must bind a fresh generation to the exact version.
It supplies the independently observed key and actual request sequence.
This module cannot authenticate the key or assert the underlying purpose.
"""
from typing import NamedTuple

from phase_request_front import _KEYS, _UNKNOWN, m

_COLUMN = {g:i for i,g in enumerate(_KEYS)}


class Key(NamedTuple):
    task: bytes
    generation: bytes
    version: bytes


class Row(NamedTuple):
    key: Key
    sequence: int
    values: tuple


def _valid(key):
    return type(key) is Key and all(type(v) is bytes and v for v in key)


class Receiver:
    """One reader. Late publication cannot change a previous decision."""

    def __init__(self, expected):
        if not _valid(expected):
            raise ValueError('trusted task generation and version required')
        self.key = expected
        self.sequence = 0
        self.stopped = False

    def choose(self, observed, sequence, method, op, row):
        if (self.stopped or not _valid(observed) or observed != self.key
                or type(sequence) is not int or sequence != self.sequence):
            self.stopped = True
            return _UNKNOWN
        self.sequence += 1
        try:
            column = _COLUMN[m.choices(method, op)]
        except ValueError:
            self.stopped = True
            return _UNKNOWN
        if row is None:
            return _UNKNOWN
        if (type(row) is not Row or not _valid(row.key) or row.key != self.key
                or type(row.sequence) is not int or row.sequence != sequence
                or type(row.values) is not tuple or len(row.values)!=len(_KEYS)):
            return _UNKNOWN
        pair = row.values[column]
        if (type(pair) is not tuple or len(pair)!=2
                or any(type(x) is not int or not 1<=x<=m.ALL for x in pair)
                or pair[0] & pair[1] != pair[0]):
            return _UNKNOWN
        return pair
