"""Exact overlap from the two FCA order margins. No individual order data."""
import json


# FCA Final Notice, Citigroup Global Markets Ltd, §§4.35–4.40.
RECEIVED, SUSPENDED, NOT_SUSPENDED, PARTIAL = 284, 242, 42, 283


def validate(n, s, p):
    if any(type(x) is not int for x in (n, s, p)) or not (0 <= s <= n and 0 <= p <= n):
        raise ValueError("Counts must be integers with 0 <= s,p <= n")


def bounds(n, s, p):
    validate(n, s, p)
    return max(0, s + p - n), min(s, p)


def tables(n, s, p):
    """Row-major 2x2 counts. Rows: suspended yes/no. Columns: partial yes/no."""
    validate(n, s, p)
    for both in range(n + 1):
        cells = (both, s - both, p - both, n - s - p + both)
        if min(cells) >= 0:
            yield cells


def check():
    n, s, p = RECEIVED, SUSPENDED, PARTIAL
    if n != s + NOT_SUSPENDED:
        raise ValueError("FCA suspension totals disagree")
    lo, hi = bounds(n, s, p)
    possible = list(tables(n, s, p))
    if [row[0] for row in possible] != list(range(lo, hi + 1)):
        raise ArithmeticError("Enumeration disagrees with exact bounds")
    return {"received": n, "suspended": s, "partial_at_cancellation": p,
            "intersection_bounds": [lo, hi], "feasible_tables_row_major": possible}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
