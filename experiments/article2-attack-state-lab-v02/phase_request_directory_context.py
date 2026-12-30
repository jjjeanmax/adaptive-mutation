"""Passive diagnostic for the directory protocol in the archived testbed.

Directory means the address lookup operation, NOT a filesystem directory.
This adapter is a hypothesis tested against counterexamples. Never use a
mask refinement as evidence of authorization, intent or task termination.
"""
from dataclasses import dataclass

ROUTINE = 1
ALL = 63


@dataclass(frozen=True)
class Prefix:
    directory: bool
    first: bool
    previous_confirmed_lookup: bool
    complete: bool
    usable: bool

    def __post_init__(self):
        if not all(type(v) is bool for v in (self.directory, self.first,
                                              self.previous_confirmed_lookup,
                                              self.complete, self.usable)):
            raise ValueError("boolean flags required")
        if self.first and self.previous_confirmed_lookup:
            raise ValueError("a first observation cannot have a predecessor")


def candidates(mask, context):
    """No mutation of the baseline. Compare a set and two laboratory rules.

    The first event is meaningful only if the start of the observed stream
    is known. A missing record or an ambiguous owner breaks continuity.
    The naive ablation ignores continuity. It is not a fallback.
    """
    if type(mask) is not int or not 1 <= mask <= ALL or type(context) is not Prefix:
        raise ValueError("mask or context")
    if not (context.usable and context.directory):
        return (mask,) * 4
    supported = mask | ROUTINE
    # Change only a non-singleton in which q0 is already possible.
    hypothesis = ((context.first or context.previous_confirmed_lookup)
                  and mask != ROUTINE and bool(mask & ROUTINE))
    naive = ROUTINE if hypothesis else mask
    bounded = naive if context.complete else mask
    return mask, supported, naive, bounded
