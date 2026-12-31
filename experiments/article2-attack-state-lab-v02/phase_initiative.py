"""Passive shadow inference of initiative, *not* incident attribution.

Local ticks in nanoseconds. One closed subscription at a time. The adapter
guarantees binding, receipt before sampling and one constant additive offset
between clocks. Neither host's time or the true offset is used in estimates.
"""
from typing import NamedTuple


class Exchange(NamedTuple):
    sent: int             # consumer clock
    seen: int             # executor clock
    replied: int          # executor clock
    received: int         # consumer clock


class Request(NamedTuple):
    history: tuple        # -1 consumer, +1 executor, 0 unknown
    anchors: tuple        # completed preceding exchanges on this binding
    demand: int | None    # on consumer
    offer: int | None     # on executor


class Estimate(NamedTuple):
    direction: int
    phases: tuple
    automatic_defender_action_authorized: bool = False


CLOSED = ('q0', 'q3', 'q5')
ARMS = ('frequency', 'majority', 'raw', 'last', 'full', 'loss', 'missing', 'shifted', 'safe')


def tick(t):
    return type(t) is int and t >= 0


def interval(anchors):
    """E - C is at least replied - received and at most seen - sent."""
    if type(anchors) is not tuple or not 1 <= len(anchors) <= 64:
        return None
    low = high = None
    last_c = last_e = -1
    for a in anchors:
        if type(a) is not Exchange or not all(map(tick, a)):
            return None
        if not (last_c < a.sent <= a.received and last_e < a.seen <= a.replied):
            return None
        lo, hi = a.replied - a.received, a.seen - a.sent
        low = lo if low is None else max(low, lo)
        high = hi if high is None else min(high, hi)
        if low > high:
            return None
        last_c, last_e = a.received, a.replied
    return low, high


def compare(demand, offer, anchors):
    bounds = interval(anchors)
    if bounds is None or not tick(demand) or not tick(offer):
        return 0
    if demand <= anchors[-1].received or offer <= anchors[-1].replied:
        return 0
    diff = offer - demand
    return -1 if diff > bounds[1] else 1 if diff < bounds[0] else 0


def estimate(direction, *, keep_alternatives=True):
    """Only for the three-function teaching domain. A direction cannot certify a role."""
    if type(direction) is not int or direction not in (-1, 0, 1):
        raise ValueError('bad direction')
    phases = CLOSED
    if not keep_alternatives and direction:
        phases = CLOSED[:1] if direction == -1 else CLOSED[1:]
    return Estimate(direction, phases)


def observe(view):
    """Production-safe default within the closed diagnostic: do not infer a role."""
    if type(view) is not Request:
        return estimate(0)
    return estimate(compare(view.demand, view.offer, view.anchors))


def experiments(view, shift):
    """Deliberately narrow hypotheses and clock perturbation for offline comparison."""
    if (type(view) is not Request or type(view.history) is not tuple
            or type(view.anchors) is not tuple or not view.anchors
            or len(view.history) != len(view.anchors) or len(view.history) > 64
            or any(type(v) is not int or v not in (-1, 0, 1) for v in view.history)
            or type(shift) is not int):
        raise ValueError('invalid comparison fixture')
    a, d, o = view.anchors, view.demand, view.offer
    majority = sum(view.history)
    raw = (int(o < d) - int(o > d)) if tick(o) and tick(d) else 0
    directions = (0, (majority > 0) - (majority < 0), raw, compare(d, o, a[-1:]),
                  compare(d, o, a), compare(d, o, a[:-1]), compare(d, None, a),
                  compare(d, o + shift if tick(o) else None, a))
    return tuple(estimate(v, keep_alternatives=False) for v in directions) + (observe(view),)
