"""Passive prefix votes with bounded influence of old adjacent pairs."""
from phase_line489 import CUT, Evidence, refine


class Bounded(Evidence):
    """Clamp each training score after each update, including the first.

    At either boundary the vote requires BOTH clamped scores to agree.
    After a gap no old-to-new edge or extra initial observation is counted.
    """
    def observe(self, op):
        vote = super().observe(op)
        self.scores = tuple(max(-CUT, min(CUT, x)) for x in self.scores)
        return vote


class Guard:
    """Refine the existing phase set only. No vote can reset task binding."""
    def __init__(self, models):
        self.prefix = Bounded(models)

    def issue(self, op, mask, previous):
        if op is None:
            if type(mask) is not int or mask != 0:
                raise ValueError('missing operation must have an empty mask')
            self.prefix.observe(None)
            return 0
        # The profile component ignores event/direct proposals.
        refine(mask,mask,mask,op,0,previous)
        vote = self.prefix.observe(op)
        return refine(mask,mask,mask,op,vote,previous)[2]
