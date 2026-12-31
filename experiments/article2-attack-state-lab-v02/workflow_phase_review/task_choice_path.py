"""Conditional inference from a sealed prefix of one enrolled task.

A revision can change its parameter at a permitted boundary. No conclusion
about benign or incident membership follows from an inconsistency.
"""
from dataclasses import dataclass, replace

from .task_selection import infer, project, validate, winning_span


def _intersection(left, right):
    if left is None or right is None:
        return None
    low, high = max(left[0], right[0]), min(left[1], right[1])
    return (low, high) if low <= high else None


def feasible(history, windows, lo, hi):
    """Last revision's attainable integers. Every window requires one change.

    A cut b is after b choices. Revisions must be nonempty. None is a
    missing choice at a known position, NOT a missing revision notice.
    """
    if (type(history) is not tuple or not 1 <= len(history) <= 256
            or type(windows) is not tuple or len(windows) >= len(history)
            or any(type(v) is not int or abs(v) > 2**63 for v in (lo, hi))
            or lo > hi):
        raise ValueError("invalid scope")
    for w in windows:
        if (type(w) is not tuple or len(w) != 2 or any(type(v) is not int for v in w)
                or not 1 <= w[0] <= w[1] < len(history)):
            raise ValueError("invalid change window")
    domain = (lo, hi)
    # For equal cut count, a new revision can use the entire domain.
    # This includes all possible continued values. There is no need to
    # retain a combinatorial list of possible past boundaries.
    states = [domain] + [None] * len(windows)
    for pos, entry in enumerate(history):
        allowed = domain
        if entry is not None:
            if type(entry) is not tuple or len(entry) != 2:
                raise ValueError("invalid receipt")
            lines, picked = entry
            validate(lines, lo, hi)
            if type(picked) is not int or not 0 <= picked < len(lines):
                raise ValueError("invalid choice")
            allowed = winning_span(lines, picked, lo, hi)
        for j in range(len(windows), -1, -1):
            reset = (j > 0 and states[j - 1] is not None
                     and windows[j - 1][0] <= pos <= windows[j - 1][1])
            states[j] = _intersection(domain if reset else states[j], allowed)
    return () if states[-1] is None else (states[-1],)


@dataclass(frozen=True)
class ChoicePath:
    """Upstream must bind the entire verified prefix to this *one* decision.

    complete covers all revision boundaries and the positions (including
    known missing choices). A new revision at the decision resets the state.
    """
    binding: tuple
    source: str
    trace: str
    recorded_ns: int
    available_ns: int
    history: tuple
    windows: tuple
    lo: int
    hi: int
    complete: bool
    same_revision: bool


def condition(result, key, policy, frame, path):
    """Supplement a one-shot selector. Never replace its operational output."""
    result.update(path_status="unavailable", path_phases=list(result["phases"]),
                  path_mechanisms=result["selection_mechanisms"])
    if (result["selection_status"] != "observed" or policy.path_source is None
            or type(path) is not ChoicePath or path.source != policy.path_source
            or path.binding != key or type(path.trace) is not str or not path.trace.strip()
            or path.trace == frame.trace or path.trace in result["evidence_ids"]
            or path.complete is not True or type(path.same_revision) is not bool
            or type(path.recorded_ns) is not int or type(path.available_ns) is not int
            or not 0 <= path.recorded_ns <= path.available_ns < frame.recorded_ns
            or result["tick_ns"] >= path.recorded_ns + policy.ttl_ns):
        return result
    try:
        support = feasible(path.history, path.windows, path.lo, path.hi)
    except ValueError:
        return result
    if not support:
        result["path_status"] = "prefix_conflict"
    elif not path.same_revision:
        result["path_status"] = "reset"
    else:
        span = _intersection(support[0], (frame.lo, frame.hi))
        if span is None:
            result["path_status"] = "input_conflict"
        else:
            kinds = infer(replace(frame, lo=span[0], hi=span[1]), policy)
            result.update(path_status="compatible", path_mechanisms=kinds,
                          path_phases=project(result["selection_prior"], kinds))
    return result
