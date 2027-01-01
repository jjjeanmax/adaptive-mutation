"""Passive per-lane voting with known completions of missing operations.

The consumer supplies completed (kind or None, status) pairs in order.
No current status, client role, neighbour, phase label or time is an input.
"""
from functools import lru_cache
from itertools import product
from types import MappingProxyType

from phase_marginal447 import Counts, maximum, NONE
from phase_request_graph402 import ALL, _check_op, _check_code

METHODS = ("bound", "visible", "blind", "exact", "returns", "support")


def validate(history, op):
    _check_op(op)
    if type(history) is not tuple or len(history) > 3:
        raise ValueError("invalid length")
    for item in history:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("invalid history")
        kind, code = item
        if kind is not None:
            _check_op(kind)
        _check_code(code)
        if code is None:
            raise ValueError("completion status missing")


def views(history):
    yield "exact", history
    for view in product(*(((a, z), (None, z)) if a is not None
                           else ((None, z),) for a, z in history)):
        if not any(a is None for a, _ in view):
            continue
        yield "returns", view
        yield "visible", tuple((a, z if a is not None else None) for a, z in view)
        yield "blind", tuple((a, None) for a, _ in view)


class ReturnVotes:
    def __init__(self, examples, answer):
        counts, compressed = {}, []
        for history, op, q in examples:
            validate(history, op)
            if type(q) is not int or q not in range(6):
                raise ValueError("invalid label")
            for mode, view in views(history):
                counts.setdefault((mode, view, op), [0]*6)[q] += 1
            compressed.append((tuple(a for a, _ in history),
                               history[-1][1] if history else None, op, q))
        self.table = MappingProxyType({k: tuple(v) for k, v in counts.items()})
        base = Counts(compressed).table

        @lru_cache(maxsize=16384)
        def estimate(short, history, op):
            h = tuple(a for a, _ in short)
            code = short[-1][1] if short else None
            row = base.get((h, code)) or base.get((h, None))
            default = (maximum(row.get(op, NONE)) if row else 0) or answer(
                tuple(((a, False), None) for a in h), op)[3]
            if all(a is not None for a, _ in history):
                return (default,) * len(METHODS)
            result = {"bound": default}
            for mode, key in views(history):
                if tuple(a for a, _ in key) != tuple(a for a, _ in history):
                    continue
                votes = self.table.get((mode, key, op), NONE)
                result[mode] = maximum(votes) or ALL
                if mode == "returns":
                    result["support"] = sum(1 << q for q, n in enumerate(votes) if n) or ALL
            return tuple(result[m] for m in METHODS)

        self._estimate = estimate

    def issue(self, short, history, op):
        validate(history, op)
        validate(short, op)
        visible = tuple(x for x in history if x[0] is not None)
        if (any(a is None for a, _ in short)
                or (visible and short[-len(visible):] != visible)
                or (len(history) < 3 and short != visible)):
            raise ValueError("inconsistent completed history")
        return self._estimate(short, history, op)
