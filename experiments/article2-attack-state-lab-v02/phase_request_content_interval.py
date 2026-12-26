"""Bounds on the overlap diagnostic when a complete channel disappears.

Assumes data deletion only. A conflicting source or a missing current text
requires an uncertain answer. Does not assign an incident or a phase.
"""
from phase_request_content import Bands, UNKNOWN


def safe_band(bands,observed,possible,*,complete):
    """Use a band only if every possible unobserved subset agrees.

    observed counts distinct shared terms after removing known terms.
    possible counts distinct terms left in the candidate after that removal.
    Caller must validate binding, completeness and origin independently.
    """
    if (type(bands) is not Bands or type(complete) is not bool
            or any(type(x) is not int for x in (observed,possible,*bands))
            or not 0<=observed<=possible or not -1<=bands.lower<bands.upper):
        return UNKNOWN
    lo = bands.decide(observed)
    return lo if complete or lo==bands.decide(possible) else UNKNOWN
