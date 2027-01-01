"""Fit observable projections without collapsing missing requests.

Each count is per original observation per projection, never per
completion guessed from an unknown operation. Diagnostics only.
"""
from collections import defaultdict
from itertools import product

from phase_request_graph402 import ALL, _check_op, _check_code


def choices(item):
    if item is None:
        return (None,)
    op, status = item
    _check_op(op)
    _check_code(status)
    if status is None:
        return (None,(op,None))
    return (None,(op,None),item)


def evaluate(counts):
    total = sum(counts)
    if not total:
        return ALL, ALL, ALL
    seen = sum(1<<j for j,k in enumerate(counts) if k)
    mode = 1 << max(range(6),key=counts.__getitem__)
    above = sum(1<<j for j,k in enumerate(counts) if 20*k>=total)
    return seen, mode, above


class Project:
    def __init__(self):
        self.all = defaultdict(lambda:[0]*6)
        self.complete = defaultdict(lambda:[0]*6)

    def add(self, history, op, phase):
        _check_op(op)
        if (type(history) is not tuple or len(history)>3 or type(phase) is not int
                or phase not in range(6)):
            raise ValueError('invalid training position')
        known = None not in history
        for obs in product(*(choices(item) for item in history)):
            self.all[obs,op][phase] += 1
            if known:
                self.complete[obs,op][phase] += 1

    def answers(self, stream, op):
        _check_op(op)
        ref, preserved, *_ = stream.proposals(op)
        if not stream.damage:
            return (ref,)*7
        history, variants = [], []
        for full,narrow in zip(stream.full,stream.narrow,strict=True):
            if len(full)==1:
                item = full[0][:2]
                history.append(item)
                variants.append((item,))
            else:
                history.append(None)
                variants.append(tuple(dict.fromkeys((a,None) for a,_,_ in narrow)))
        key = (tuple(history),op)
        seen, mode, threshold = evaluate(self.all.get(key,()))
        entire = evaluate(self.complete.get(key,()))[0]
        counts = [0]*6
        for variant in product(*variants):
            for i,n in enumerate(self.complete.get((variant,op),())):
                counts[i] += n
        server = evaluate(counts)[0]
        return ref, preserved, seen, mode, threshold, entire, server
