"""Online prior adjustment for a single bound stream, never an action.

Requires a full-support source prior and probabilities in the same class order.
Approximates a change in class mix. Conditional stability and calibration of
the source classifier are hypotheses, not guarantees. Never share state across
organizations. Only a strictly earlier batch may affect an observation.
"""
from math import fsum, isfinite


def _check(row, size, strict=False):
    if (type(row) is not tuple or len(row) != size or size < 2 or
            any(type(x) not in (int,float) or not 0 <= x <= 1 or
                (strict and x < 1e-12) for x in row) or abs(fsum(row)-1) > 1e-12):
        raise ValueError('invalid probability vector')


class Mixture:
    """Single writer. Pass all simultaneous observations together.

    effective_class_mass is initialized to mass * prior. At each step all
    posteriors are computed against the old state and then added atomically.
    Never pass labels, identities, other streams, or a duplicate batch.
    """

    def __init__(self, prior, mass=32):
        if type(prior) is not tuple or type(mass) is not int or not 1 <= mass <= 10**9:
            raise ValueError('invalid prior or mass')
        _check(prior, len(prior), True)
        self._prior = prior
        self._counts = tuple(mass*v for v in prior)
        self._scale = (1.,)*len(prior)

    def estimate(self, p):
        """Prediction without assimilation, e.g. for missing history."""
        _check(p, len(self._prior))
        weights = tuple(v*w for v,w in zip(p,self._scale))
        total = fsum(weights)
        if not isfinite(total) or total <= 0:
            raise ValueError('invalid weights')
        return tuple(v/total for v in weights)

    def observe(self, batch):
        if type(batch) is not tuple or not batch:
            raise ValueError('one nonempty cohort required')
        forecasts = tuple(self.estimate(p) for p in batch)
        counts = tuple(old+fsum(col) for old,col in zip(self._counts, zip(*forecasts)))
        total = fsum(counts)
        scale = tuple((n/total)/p for n,p in zip(counts,self._prior))
        if not all(isfinite(x) and x>0 for x in scale):
            raise ValueError('invalid update')
        self._counts, self._scale = counts, scale
        return forecasts
