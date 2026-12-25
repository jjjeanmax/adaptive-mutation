"""Passive per-task estimates for a registered, bounded message format.

The caller supplies one complete unmerged history in receipt order. Lengths
and monotonic times must refer to that format and one clock. No identity,
role, endpoint, content, future observation or intervention is an input.
A support set records past examples, not evidence that a task is malicious.
"""
from bisect import bisect_right
from types import MappingProxyType
from typing import NamedTuple

ALL = 63
VIEWS = ("count", "coarse", "exact", "gaps", "order", "both")
BOUNDS = (50_000_000, 100_000_000, 200_000_000)
MAX_LINES = 64


class Line(NamedTuple):
    occurred_ns: int
    received_ns: int
    size: int


class Decision(NamedTuple):
    phases: int = ALL
    reason: str = "unsupported"


def describe(rows, cut):
    """Return all six controls without absolute time or an episode clock."""
    if (type(rows) is not tuple or not 1 <= len(rows) <= MAX_LINES
            or type(cut) is not int or cut <= 0):
        return None
    symbols = {}
    order, sizes, gaps = [], [], []
    last = -1
    previous = None
    for e in rows:
        if (type(e) is not Line or any(type(v) is not int for v in e)
                or not (0 <= e.occurred_ns <= e.received_ns < cut)
                or e.received_ns < last or not 0 < e.size < 2**63):
            return None
        if previous is not None:
            gaps.append(bisect_right(BOUNDS, e.received_ns-last))
        direction = 0 if previous is None else int(e.size > previous)-int(e.size < previous)
        order.append((symbols.setdefault(e.size, len(symbols)), direction))
        sizes.append(e.size)
        previous, last = e.size, e.received_ns
    gaps.append(bisect_right(BOUNDS, cut-last))
    return (len(rows), tuple(n.bit_length() for n in sizes), tuple(sizes),
            tuple(gaps), tuple(order), (tuple(order), tuple(gaps)))


class LineSupport:
    """Immutable dictionary fitted for exactly one externally declared service."""
    def __init__(self, schema, examples):
        if type(schema) is not str or not schema.strip():
            raise ValueError("invalid format")
        banks = [{} for _ in VIEWS]
        for rows, cut, q in examples:
            fields = describe(rows, cut)
            if fields is None or type(q) is not int or not 0 <= q < 6:
                raise ValueError("invalid development sample")
            for bank, key in zip(banks,fields,strict=True):
                bank[key] = bank.get(key,0) | (1 << q)
        if not banks[0]:
            raise ValueError("empty support")
        self.schema = schema
        self.banks = tuple(MappingProxyType(t) for t in banks)

    def evaluate(self, rows, cut, *, schema, complete):
        if type(schema) is not str or schema != self.schema or complete is not True:
            return (Decision(ALL, "unverified_history"),)*len(VIEWS)
        fields = describe(rows,cut)
        if fields is None:
            return (Decision(ALL, "invalid_history"),)*len(VIEWS)
        return tuple(Decision(bank[key], "observed") if key in bank else Decision()
                     for bank, key in zip(self.banks,fields,strict=True))

    def estimate(self, rows, cut, *, schema, complete):
        return self.evaluate(rows,cut,schema=schema,complete=complete)[VIEWS.index("order")]
