"""Passive recovery of missing binary completion bits from closed groups.

The two feeds must independently enumerate *all* completed requests for the
same service/window, using the same success definition. Equality of counts
alone is insufficient. Neither origin authenticity nor a correct numeric
total can be inferred from these consistency checks.
"""
from typing import NamedTuple
from phase_request_history import key


class Window(NamedTuple):
    scope: str
    start: int
    stop: int


class Total(NamedTuple):
    window: Window
    keys: tuple[str, ...]
    successes: int
    received: int


class Reconciliation(NamedTuple):
    reason: str
    updates: dict[str, bool]


def valid_window(w):
    return (type(w) is Window and key(w.scope)
            and type(w.start) is type(w.stop) is int and 0 <= w.start < w.stop)


def reconcile(window, known, total, now):
    """Deduce forced bits only. None means a missing terminal outcome.

    Caller checks uniqueness while building 'known'. Use integer nanoseconds
    on a single clock and include only closed, disjoint groups. 'received'
    is when the whole report became available, not when it was requested.
    """
    if not (valid_window(window) and type(known) is dict and known
            and all(key(k) and (b is None or type(b) is bool) for k,b in known.items())
            and type(total) is Total and valid_window(total.window)
            and total.window == window and type(total.keys) is tuple
            and type(total.received) is type(now) is type(total.successes) is int):
        return Reconciliation('invalid', {})
    if not window.stop <= total.received < now:
        return Reconciliation('unavailable', {})
    if not (len(total.keys) == len(known) and all(key(k) for k in total.keys)
            and set(total.keys) == known.keys()):
        return Reconciliation('membership', {})
    missing = [k for k,b in known.items() if b is None]
    remaining = total.successes - sum(b is True for b in known.values())
    if not 0 <= remaining <= len(missing):
        return Reconciliation('conflict', {})
    if not missing:
        return Reconciliation('complete', {})
    if remaining not in (0, len(missing)):
        return Reconciliation('ambiguous', {})
    return Reconciliation('resolved', dict.fromkeys(missing, remaining > 0))
