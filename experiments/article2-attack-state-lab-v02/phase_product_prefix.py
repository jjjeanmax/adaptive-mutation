"""Passive prefix inference for the three synthetic roles of task_product.

An observed block is complete. An absent block is uninformative. Never infer
lack of a second purpose from a prefix that can still change. No owner, order
or timestamp is a predictor. Caller enrolls a channel per active invocation.
"""
from typing import NamedTuple

from phase_invocation import Invocation, valid, time_ok
from workflow_phase_review.task_product import recognize, WIDTHS

POSSIBLE = (0, 3, 5)


class Candidates(NamedTuple):
    full: tuple
    early: tuple


class Prefix:
    """One change point per optional product, possibly in any block."""
    def __init__(self, owner, required, size=4):
        if not (type(owner) is Invocation and time_ok(owner.serial)
                and all(valid(s) for s in (owner.session, owner.task, owner.call))
                and type(required) is int and required in WIDTHS
                and type(size) is int and size > 0):
            raise ValueError('invalid registration')
        self.owner = owner
        self.required = required
        self.size = size
        self.last = self.count = 0
        self.ordinary = True
        # Inclusive bounds on first block with the extra product.
        self.bounds = {3: (1, size), 5: (1, size)}
        self.fault = False

    def read(self, owner):
        if (type(owner) is not Invocation or not time_ok(owner.serial)
                or owner != self.owner or self.fault):
            return Candidates(POSSIBLE, POSSIBLE)
        early = ((0,) if self.ordinary else ()) + tuple(self.bounds)
        return Candidates(early if self.count == self.size else POSSIBLE, early)

    def update(self, owner, index, block, outputs):
        if type(owner) is not Invocation or not time_ok(owner.serial) or owner != self.owner:
            return self.read(owner)
        if self.fault:
            return self.read(owner)
        try:
            if (type(index) is not int or not self.last < index <= self.size
                    or type(block) is not bytes):
                raise ValueError('invalid block')
            seen = recognize(block, outputs)
            if self.required not in seen:
                raise ValueError('missing mandatory output')
        except (TypeError, ValueError):
            self.fault = True
            return self.read(owner)
        self.count += 1
        self.last = index
        self.ordinary &= seen == {self.required}
        for role, (lo, hi) in list(self.bounds.items()):
            extra = 4 if role == 3 else 16
            if seen == {self.required}:
                if extra != self.required:
                    lo = max(lo, index + 1)
            elif seen == {self.required, extra}:
                hi = min(hi, index)
            else:
                lo = hi + 1
            if lo <= hi:
                self.bounds[role] = (lo, hi)
            else:
                del self.bounds[role]
        self.fault = not self.ordinary and not self.bounds
        return self.read(owner)
