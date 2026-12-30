"""Passive 2x2 bounds for one version of a two-product, two-party delivery.

The caller supplies complete, current row/column totals from the same
transaction and separately attested policy limits on cell (0,0).
Missing or inconsistent observations never grant permission or prove intent.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Volume:
    status: str
    minimum: int | None = None
    maximum: int | None = None


def assess(rows, cols, policy, cells=()):
    """Bound cell (0,0) without assuming any prior over feasible matrices.

    Each entry in cells is (row, column, observed_count). Zero is allowed.
    """
    for pair in (rows, cols, policy):
        if (type(pair) is not tuple or len(pair) != 2 or
                any(type(v) is not int or v < 0 for v in pair)):
            return Volume("invalid")
    if type(cells) is not tuple or sum(rows) != sum(cols) or policy[0] > policy[1]:
        return Volume("invalid")
    r, _ = rows
    c, d = cols
    left, right = max(0, r-d), min(r, c)
    seen = set()
    for entry in cells:
        if (type(entry) is not tuple or len(entry) != 3 or
                any(type(v) is not int or v < 0 for v in entry)):
            return Volume("invalid")
        i, j, count = entry
        if i > 1 or j > 1 or (i, j) in seen:
            return Volume("invalid")
        seen.add((i, j))
        implied = (count, r-count, c-count, count+r-d)[i*2+j]
        if not left <= implied <= right:
            return Volume("invalid")
        left = right = implied
    lo, hi = policy
    if left > hi or right < lo:
        return Volume("violation", left, right)
    if lo <= left and right <= hi:
        return Volume("within", left, right)
    return Volume("ambiguous", left, right)
