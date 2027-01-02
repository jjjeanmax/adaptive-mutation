"""Passive classification of a numeric continuation registered before resumption.

Each finite program maps a four-bit result to a physical copy. The directory
maps that copy to a logical consumer. A possible switch and an observed switch
are different targets. No result or script label is an estimator input.
"""
from dataclasses import dataclass

OLD, NEW, BOTH = 1, 2, 3


@dataclass(frozen=True)
class Plan:
    version: int
    original: int
    stride: int
    bias: int
    copies: tuple
    owners: tuple

    def __post_init__(self):
        if (type(self.copies) is not tuple or type(self.owners) is not tuple
                or len(self.copies)!=16 or not self.owners):
            raise ValueError('incomplete program')
        values=(self.version,self.original,self.stride,self.bias,*self.copies,*self.owners)
        if any(type(x) is not int or x<0 for x in values):
            raise ValueError('invalid program value')
        if not (0<self.stride<16 and self.stride%2 and self.bias<16):
            raise ValueError('invalid permutation')
        if max(self.copies)>=len(self.owners):
            raise ValueError('unregistered copy')


def classify(plan, points=range(16)):
    """Bit 0 means the previous consumer is reachable, bit 1 a different one."""
    if plan is None:
        return BOTH
    mask=0
    for value in points:
        if type(value) is not int or not 0<=value<16:
            raise ValueError('invalid input')
        copy=plan.copies[(plan.stride*value+plan.bias)%16]
        mask |= OLD if plan.owners[copy]==plan.original else NEW
    if not mask:
        raise ValueError('empty support')
    return mask


def table_rule(plan):
    """Direct comparison by enumerating every registered physical copy used.

    The odd stride is invertible modulo 16. Thus all slots are reachable.
    """
    if plan is None:
        return BOTH
    return NEW if any(plan.owners[c]!=plan.original for c in plan.copies) else OLD


def decision(rule, active, cached, carry, defer):
    """No phase inference from stale records, except the named negative control."""
    if rule=='carry':
        return carry
    if rule=='defer':
        return defer
    if rule=='stale':
        return classify(cached)
    if rule=='active':
        return table_rule(active)
    if rule=='two':
        return classify(active,(0,15))
    if rule in ('stable','late','protect','joint'):
        mask=classify(active)
        if rule=='joint' and mask==BOTH:
            return defer
        return mask
    raise ValueError('unknown rule')


def allow(rule, mask):
    if mask==NEW or (rule=='protect' and mask==BOTH):
        return False
    return True


def current(plan, version):
    if type(version) is not int or version<0:
        raise ValueError('invalid version')
    return plan if plan is not None and plan.version==version else None
