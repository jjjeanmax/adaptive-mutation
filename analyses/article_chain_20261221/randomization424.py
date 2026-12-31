"""One-sided paired randomization test for the fixed reference A in PLAN424."""
from bisect import bisect_left


def _totals(values):
    totals = [0]
    for delta in values:
        # Preserve multiplicity, even when swapping the two roles gives a tie.
        totals = [old + change for old in totals for change in (delta, -delta)]
    return totals


def exact(deltas):
    """Test for extra losses with T, conditional on exchangeable B/T runs.

    Each input is losses(A,T) minus losses(A,B) for an entire triple. Split
    the triples in half to count the inclusive upper tail using integer sums.
    """
    values = []
    for delta in deltas:
        if type(delta) is not int or len(values) >= 20:
            raise ValueError('expected 1 to 20 integer differences')
        values.append(delta)
    if not values:
        raise ValueError('at least one paired difference is required')
    observed = sum(values)
    half = len(values) // 2
    right = sorted(_totals(values[half:]))
    greater_equal = sum(len(right) - bisect_left(right, observed - left)
                        for left in _totals(values[:half]))
    assignments = 1 << len(values)
    return dict(observed=observed, greater_equal=greater_equal,
                assignments=assignments, p=greater_equal / assignments)
