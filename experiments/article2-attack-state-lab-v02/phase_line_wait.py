"""Passive per-task support with bounded waiting-time refinement.

Only one verified service format, with the type comparison made on the
visible rows by the caller. A missing row on an incomplete channel is not
evidence of task purpose.
"""
from types import MappingProxyType

from phase_line_change import ChangeSupport
from phase_line_size import ALL, Decision, describe

WINDOW_NS = 100_000_000


def _key(rows, cut, changes):
    shape = describe(rows, cut)
    if shape is None or not ChangeSupport._valid(changes, len(rows)):
        return None
    age = (cut - rows[0].received_ns) // WINDOW_NS if len(rows) == 1 else None
    return shape[4], changes, age


class WaitSupport:
    """Compare the original and expanded sets at the same causal cut."""

    def __init__(self, schema, examples):
        full, expanded = {}, {}
        data = []
        for rows, cut, changes, phase, deletions in examples:
            code = _key(rows, cut, changes)
            if code is None or type(phase) is not int or not 0 <= phase < 6:
                raise ValueError("invalid row or label")
            if type(deletions) is not tuple or len(deletions) != len(rows):
                raise ValueError("one comparison per removed row required")
            data.append((rows, cut, changes, phase))
            full[code] = full.get(code, 0) | 1 << phase
            for i, reduced in enumerate(deletions):
                kept = rows[:i] + rows[i+1:]
                if not kept:
                    if reduced != ():
                        raise ValueError("empty history")
                    continue
                key = _key(kept, cut, reduced)
                if key is None:
                    raise ValueError("invalid reduced comparison")
                # All unaffected comparisons must refer to the original rows.
                if (reduced[:max(0,i-1)] != changes[:max(0,i-1)]
                        or reduced[i:] != changes[i+1:]):
                    raise ValueError("inconsistent comparison")
                expanded[key] = expanded.get(key, 0) | 1 << phase
        self.base = ChangeSupport(schema, data)
        self.full = MappingProxyType(full)
        # Never narrow an unseen history on deletion examples alone.
        self.robust = MappingProxyType({k: full[k] | expanded.get(k, 0) for k in full})

    def evaluate(self, rows, cut, changes, *, schema, complete):
        first = self.base.predict(rows, cut, changes, schema=schema, complete=complete)
        if first.reason in ("unverified_history", "invalid_history", "invalid_changes"):
            return (first,)*3
        if changes is None:
            return first, Decision(ALL, "missing_type"), Decision(ALL, "missing_type")
        key = _key(rows, cut, changes)
        if key not in self.full:
            return first, Decision(), Decision()
        return (first, Decision(self.full[key], "observed"),
                Decision(self.robust[key], "observed_or_drop"))
