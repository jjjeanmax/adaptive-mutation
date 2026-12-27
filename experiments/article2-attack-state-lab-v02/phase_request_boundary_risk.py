"""Passive uncertainty at a change of state. Never replace a previous candidate.

The table contains a percentage lower rounding of the observed fraction of
ambiguous labels and a union of their phases. Scope keys, clock, sequencing
and observed service outcomes of *this* request are not features.
"""
from functools import lru_cache

from phase_request_dispatch_tree import DispatchModel
from phase_request_handler_history import COUNT
from phase_request_two_lines import ALL


def key_at(x, bit):
    """Same finite vocabulary for calibration and live requests."""
    start = 33
    kind = x.index(1,start,start+COUNT)-start
    prev = x[start+COUNT:start+2*COUNT]
    return (bit,kind,x[0],x[1],x[2],prev.index(1) if 1 in prev else -1,x[4])


def live_key(bit,history,verb,service,kind):
    run = same = 0
    for i,(v,_,s) in enumerate(reversed(history)):
        if run==i and v==verb and i<4:
            run += 1
        if same==i and s//COUNT==service and i<6:
            same += 1
        if i>=run and i>=same or i>=5:
            break
    last = history[-1] if history else (-1,-1,-1)
    return (bit,kind,verb,run,same,last[2]%COUNT if history else -1,last[1])


def lookup(table, key):
    for n in range(len(key),1,-1):
        pair = table.get(key[:n])
        if pair is not None:
            return pair
    return (0,key[0])


def validate(spec):
    cuts = tuple(spec['cuts'])
    if len(cuts)!=6 or any(type(t) is not int or not 1<=t<=101 for t in cuts):
        raise ValueError('invalid risk cut')
    allowed = ((1,2,4,8,16,32),range(COUNT),range(2),range(5),range(7),
               range(-1,COUNT),range(-1,3))
    table = {}
    for key,p,mask in spec['rows']:
        key = tuple(key)
        if (not 2<=len(key)<=7 or
                any(type(x) is not int or x not in d for x,d in zip(key,allowed))
                or key in table or type(p) is not int or not 0<=p<=100
                or type(mask) is not int or not 1<=mask<=ALL or not mask&key[0]
                or (p and mask==key[0])):
            raise ValueError('invalid risk row')
        table[key] = p,mask
    return cuts,table


class BoundaryModel(DispatchModel):
    """Same trusted history and unknown handling as the original observer."""

    def __init__(self, base, spec):
        if base['threshold']!=50:
            raise ValueError('wrong base decision threshold')
        super().__init__(base)
        dispatch = self.walk
        cuts,table = validate(spec)

        @lru_cache(maxsize=16384)
        def walk(history,verb,service,kind):
            pair = dispatch(history,verb,service,kind)
            bit,fixed = pair
            if bit==ALL:
                return pair
            risk,expanded = lookup(table,live_key(bit,history,verb,service,kind))
            return (expanded,fixed) if risk>=cuts[bit.bit_length()-1] else pair
        self.walk = walk
