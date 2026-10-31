"""Predeclared timing design; no scenario state or observations are accepted here."""
from __future__ import annotations
import math
import random


def mutation_fraction(seed: int, repetition: int, strata: int = 3) -> tuple[float, int]:
    """One random time in a prespecified time stratum within [0.1, 0.9].

    Repetitions cycle through strata equally for every scenario, not through q labels.
    Seeds belong to a dedicated RNG stream, separate from agent and client behavior.
    """
    if not isinstance(strata,int) or strata<1 or not isinstance(repetition,int) or repetition<0:
        raise ValueError('Positive integer strata and nonnegative repetition required.')
    slot=repetition%strata
    lo=.1+.8*slot/strata;hi=.1+.8*(slot+1)/strata
    return random.Random(seed).uniform(lo,hi),slot


def context_grid(value: str) -> list[float]:
    try: values=[float(s) for s in value.split(',')]
    except (ValueError,AttributeError) as exc:
        raise ValueError('Context grid must be comma-separated positive seconds.') from exc
    if not values or any(not math.isfinite(v) or v<=0 for v in values):
        raise ValueError('Context horizons must be positive and finite.')
    return sorted(set(values))
