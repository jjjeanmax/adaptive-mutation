"""An applicability check on the existing task-conditioned model.

Only training histories enter this index. Presence is not a purpose witness.
"""
from types import MappingProxyType

from phase_request_conditional_refinement import ALL, refine
from phase_request_competing import WIDTH

MODES = ('joint_unique','joint_seen','own_unique','own_seen')


class TrainingSupport:
    def __init__(self, examples):
        own, joint = {}, {}
        for x,y,q in examples:
            if type(q) is not int or not 0 <= q < 6 or not valid(x) or (y is not None and not valid(y)):
                raise ValueError('invalid training sample')
            own[x] = own.get(x,0) | 1<<q
            joint[x,y] = joint.get((x,y),0) | 1<<q
        self.own = MappingProxyType(own)
        self.joint = MappingProxyType(joint)

    def estimate(self, previous, masks, linked, states):
        candidate = refine(previous, masks, linked, retain_routine=False)
        if candidate == previous:
            return (previous,)*len(MODES)
        coverage = [0,0]
        for pair in states:
            if type(pair) is not tuple or len(pair) != 2:
                raise ValueError('invalid pair')
            x,y = pair[linked],pair[1-linked]
            if x is None:
                return (previous,)*len(MODES)
            if not valid(x) or (y is not None and not valid(y)):
                raise ValueError('invalid history')
            for i,bits in enumerate((self.joint.get((x,y)),self.own.get(x))):
                # The high bit records any missing state, even in a mixed set.
                coverage[i] |= bits if bits else ALL+1
        return tuple(candidate if bits and bits <= ALL and (not unique or bits == candidate)
                     else previous for bits in coverage for unique in (True,False))


def valid(x):
    return type(x) is tuple and len(x) == WIDTH and all(type(z) is int and z >= -1 for z in x)
