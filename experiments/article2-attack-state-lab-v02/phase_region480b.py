"""Passive binding to an output region of a trusted local operation.

Only complete, fixed one-dimensional byte views in the same process. A
descriptor is trusted for the duration of a call. A subsequent copy is
not visible. No arbitrary memory access, no address or identifier export.
"""
import numpy as np


def _check(array):
    if (type(array) is not np.ndarray or array.dtype != np.uint8 or array.ndim != 1
            or not array.flags.writeable or not 1 <= array.size <= 4096
            or array.strides[0] == 0):
        raise ValueError('need nonempty writable byte vector')


def _geometry(array):
    stride = array.strides[0]
    start = array.ctypes.data
    if stride < 0:
        start += stride * (array.size - 1)
    return start, abs(stride), array.size


def _overlap(a, b):
    # Bound effort. Failure must not give an apparently unique owner.
    try:
        return bool(np.shares_memory(a, b, max_work=32))
    except np.exceptions.TooHardError:
        return None


class Regions:
    """A view contains the complete output of exactly one enrolled reader.

    Retain the original arrays so their storage cannot be recycled. Only the
    two fixed layouts are accepted. Re-registration required on reassignment.
    """
    def __init__(self, left, right):
        _check(left)
        _check(right)
        if left.size != right.size or _overlap(left, right) is not False:
            raise ValueError('two disjoint equal size output regions required')
        self.regions = (left.view(), right.view())
        self.keys = {_geometry(v): i for i,v in enumerate(self.regions)}
        self.length = left.size

    def owners(self, out, mode):
        _check(out)
        if mode not in ('blind','bounds','exact','cells'):
            raise ValueError('unsupported observation')
        if out.size != self.length or mode == 'blind':
            return 3
        if mode == 'cells':
            i = self.keys.get(_geometry(out))
            return 3 if i is None else 1 << i
        result = 0
        for i,v in enumerate(self.regions):
            if mode == 'bounds':
                hit = np.may_share_memory(out, v)
            else:
                hit = _overlap(out, v)
                if hit is None:
                    return 3
            if hit:
                result |= 1 << i
        # The exact test finds overlap, not full coverage. Enforce the
        # full-region contract even when one cell is shared accidentally.
        if result in (1,2) and mode == 'exact':
            if _geometry(out) != _geometry(self.regions[result-1]):
                return 3
        return result or 3

    def estimate(self, out, mode, masks):
        if len(masks) != 2 or any(type(m) is not int or not 1 <= m < 64 for m in masks):
            raise ValueError('two phase sets required')
        who = self.owners(out,mode)
        return who, masks[who-1] if who != 3 else masks[0] | masks[1]
