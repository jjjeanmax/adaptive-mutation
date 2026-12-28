"""Passive two-line inference with causal constraints on attribution.

Only for a fixed pair of serial lines with complete prior return notices.
Caller must preserve lane order within each history until after this check.
"""
from phase_request_two_lines import ALL


def unique_line(states):
    """The same one free line must exist in every possible assignment."""
    owner = None
    for pair in states:
        if len(pair) != 2:
            raise ValueError('expected two lines')
        open_lines = [i for i,h in enumerate(pair) if h is not None]
        if len(open_lines) != 1 or owner not in (None, open_lines[0]):
            return False
        owner = open_lines[0]
    return owner is not None


def reconcile(states, prior, proposed, comparison):
    """Never infer the identity of a task from agreement of estimators."""
    for x in (prior, proposed, comparison):
        if type(x) is not int or not 1 <= x <= ALL:
            raise ValueError('invalid phase set')
    strict = proposed if unique_line(states) else prior | proposed
    agreement = proposed if proposed == comparison else strict
    return strict, agreement
