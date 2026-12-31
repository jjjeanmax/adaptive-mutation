"""Conditional destination evidence. No event outcome, identity or phase label."""
from fractions import Fraction
from functools import lru_cache
from math import isfinite, lcm, log
from typing import NamedTuple


@lru_cache(maxsize=16384)
def fraction(value):
    if not isfinite(value) or not 0 < value <= 1:
        raise ValueError('frequency outside (0,1]')
    exact = Fraction(value).limit_denominator(100000)
    if abs(float(exact) - value) > 1e-14:
        raise ValueError('no adequate rational reconstruction')
    return exact


class Profile(NamedTuple):
    raw: tuple
    lower: float
    upper: float
    correction: tuple


def profile(device, network, recipient, application):
    """Assume one inclusive denominator. Its minimum need not be the true one."""
    if recipient is None:
        return None
    d, i, b, a = map(fraction, (device, network, recipient, application))
    unit = lcm(*(x.denominator for x in (d, i, b, a)))
    lower = float((unit*b - 1)/(unit - 1)) if unit > 1 else 0.0
    upper = float(b)
    raw = tuple(-log(x) for x in (d, i, a, b))
    gap = raw[-1] - sum(raw[:3])/3
    # Positive and negative contrasts are not constrained to have the
    # same regression slope. No protected destination data required.
    return Profile(raw, lower, upper, (upper-lower, int(lower == 0),
                                       max(0.0, gap), max(0.0, -gap)))
