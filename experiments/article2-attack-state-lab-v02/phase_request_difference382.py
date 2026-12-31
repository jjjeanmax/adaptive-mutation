"""Passive two-task diagnostic at a verified common completion boundary.

Both tasks belong to the same authenticated scope. Their completed histories
must be exact. The third, independent observation of the current caller's
history may have erasures and at most one substitution per query. Never use
the guessed caller to update either history. No authorization is produced.
"""
from typing import NamedTuple

from phase_request_pooled import ALL, DEPTH, OPS, _check_status, _index


def completed(op, status):
    """16 possible symbols. Zero is a valid observation, not an erasure."""
    _check_status(status)
    return 2 * _index(op) + int(status == 200)


def _valid(value):
    return type(value) is int and 0 <= value < 2 * len(OPS)


class Decision(NamedTuple):
    phases: int
    lane: int | None


class Question:
    """One local comparison, not a credential. Offsets are newest first."""

    __slots__ = ('_offsets', '_candidates', '_complete')

    def __init__(self, histories, *, complete, control=None):
        if (type(histories) is not tuple or len(histories) != 2 or
                type(complete) is not bool or control not in (None, 'last', 'tail')):
            raise ValueError('bad history query')
        for history in histories:
            if (type(history) is not tuple or len(history) > DEPTH or
                    not all(_valid(v) for v in history)):
                raise ValueError('invalid chronological history')
        left, right = histories
        self._complete = complete and len(left) == len(right)
        offsets = range(1, len(left) + 1) if self._complete else ()
        self._offsets = tuple(i for i in offsets if control or left[-i] != right[-i])
        self._offsets = self._offsets[:1 if control == 'last' else 3]
        self._candidates = tuple(tuple(h[-i] for i in self._offsets) for h in histories)

    @property
    def offsets(self):
        return self._offsets

    def decide(self, masks, answer, *, aligned, errors=1):
        """One verified caller response per frozen comparison, None for lost symbols.

        aligned certifies identity scope, generation, completion count and
        association to this query. The caller authenticates these separately.
        A lost answer does not imply a missing candidate history.
        """
        if (type(masks) is not tuple or len(masks) != 2 or
                any(type(m) is not int or not 1 <= m <= ALL for m in masks) or
                type(aligned) is not bool or type(errors) is not int or errors not in (0, 1)):
            raise ValueError('invalid decision inputs')
        if not self._complete or not aligned:
            return Decision(ALL, None)
        if (type(answer) is not tuple or len(answer) != len(self._offsets) or
                any(v is not None and not _valid(v) for v in answer)):
            raise ValueError('malformed response')
        union = 0
        compatible = []
        for lane, candidate in enumerate(self._candidates):
            distance = sum(v is not None and v != x for v, x in zip(answer, candidate, strict=True))
            if distance <= errors:
                compatible.append(lane)
                union |= masks[lane]
        return Decision(union or ALL, compatible[0] if len(compatible) == 1 else None)
