"""State of completed reads since the last successful open, per serial task.

Experimental O-only refinement. The count describes observable behaviour,
not authorization. Training in this lab gives only q0 and q2 on O.
"""
from functools import lru_cache

from phase_request_graph402 import _check_code, _check_op

START = frozenset({(0, False)})
MASKS = ("returns", "any", "before", "cautious")


@lru_cache(maxsize=512)
def _advance(states, op, status, freeze):
    out = set()
    for count, attempted in states:
        # All other operations/results are equivalent to a no-op here.
        if op in ("O", None):
            if status in (200, None):
                out.add((0, False))
            if status != 200:
                out.add((count, freeze))
        if op in ("C", None) and status in (401, None):
            out.add((count if attempted else min(count + 1, 2), attempted))
        if op is None or (op != "O" and (op != "C" or status != 401)):
            out.add((count, attempted))
    return frozenset(out)


def estimate(states, uncertain):
    result = 0
    for count, _ in states:
        result |= (4 if count == 2 else 5 if uncertain and count == 1 else 1)
    return result


class Opening:
    """One instance per linked history. Gaps must be explicit completions."""
    def __init__(self):
        self.any = self.before = START

    def complete(self, op, code):
        if op is not None:
            _check_op(op)
        _check_code(code)
        self.any = _advance(self.any, op, code, False)
        self.before = _advance(self.before, op, code, True)

    def issue(self, op, base):
        _check_op(op)
        if type(base) is not int or not 1 <= base <= 63:
            raise ValueError("invalid phase mask")
        if op != "O":
            return (base,) * len(MASKS)
        return (base, estimate(self.any, False), estimate(self.before, False),
                estimate(self.before, True))
