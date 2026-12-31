"""Observe an actual opening, never issue a speculative or authorization signal.

The closed result assumes exactly the lab clients and complete, ordered calls.
A routine process with the same prefix invalidates that assumption. In open
use both the routine and access phases remain possible on a matched opening.
"""
from typing import NamedTuple

ROUTINE, ACCESS = 1, 4
READS = ('D', 'C', 'X')


class Estimates(NamedTuple):
    base: int
    any_open: int
    witnessed: int
    closed: int
    open_world: int
    all_open_world: int
    adjacent_only: int


class Opening:
    """One observer per bound job. Code and timing are never inspected."""
    def __init__(self):
        self._number = -1
        self._reset()

    def _reset(self):
        self._reads = 0
        self._last = None
        self._witness = self._adjacent = False

    def observe(self, number, op, base):
        if (type(number) is not int or number <= self._number or type(base) is not int
                or not 1 <= base <= 63 or type(op) is not str
                or op not in (*READS, 'G', 'O', 'H', 'J', 'R')):
            self._reset()
            raise ValueError('invalid serial, operation or phase set')
        if number != self._number+1:
            self._reset()
        self._number = number
        if op != 'O':
            if self._last == 'O' or op not in (*READS,'G'):
                self._reset()
            if op in READS:
                self._reads = min(2, self._reads+1)
            self._last = op
            return Estimates(*(base,)*7)
        if self._last != 'O':
            self._adjacent = self._last == 'G'
            self._witness = self._adjacent and self._reads >= 2
        self._last = op
        any_open = base | ACCESS
        either = any_open | ROUTINE
        return Estimates(base, any_open, any_open if self._witness else base,
                         ACCESS if self._witness else base,
                         either if self._witness else base, either,
                         ACCESS if self._adjacent else base)
