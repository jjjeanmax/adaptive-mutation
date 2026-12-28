"""Passive refinement using only two forecasts for the same request."""
from phase_request_two_lines import ALL


def refine(candidate, original):
    """Retain the set on contradiction. No history or target data required."""
    if any(type(x) is not int or not 1<=x<=ALL for x in (candidate,original)):
        raise ValueError('invalid phase mask')
    if candidate.bit_count()>1 and original.bit_count()==1 and original & candidate:
        return original
    return candidate
