"""Passive two-class assessment with uncertain selection of the reference set.

No case verdict is a phase or an authorization. Counts refer to earlier
reviews of the same signal within one organization, divided into disjoint
strata by object agreement. Treat unverified or incomplete input as unknown.
"""
from functools import lru_cache

from phase_case_context import BOTH, verdict


def _neighbors(frame, known):
    """Original, then each possible insertion, deletion and label correction."""
    yield frame
    for i in range(0 if known else 2, 4):
        row = list(frame)
        row[i] += 1
        yield tuple(row)
        if frame[i]:
            row[i] -= 2
            yield tuple(row)
            row[i ^ 1] += 1
            yield tuple(row)


def _classify(row, minimum):
    pos, neg, rest_pos, rest_neg = row
    if pos+neg < minimum:
        pos += rest_pos
        neg += rest_neg
    return verdict(pos, pos+neg)


@lru_cache(maxsize=16384)
def _union(frame, known, minimum):
    result = 0
    for possible in _neighbors(frame, known):
        result |= _classify(possible, minimum)
        if result == BOTH:
            break
    return result


def robust_case(frame, *, known, minimum, complete):
    """Return possible case types after at most one edit to earlier evidence.

    frame = (linked TP, linked BP, other TP, other BP). known refers to
    object availability on the query. A missing object cannot have a match.
    A known empty linked history is different from an unknown object.
    """
    if (complete is not True or type(known) is not bool or
            type(minimum) is not int or minimum <= 0 or
            type(frame) is not tuple or len(frame) != 4 or
            any(type(n) is not int or n < 0 for n in frame) or
            (not known and (frame[0] or frame[1]))):
        return BOTH
    return _union(frame, known, minimum)
