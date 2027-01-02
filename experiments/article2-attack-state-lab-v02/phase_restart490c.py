"""Detect a possible task restart without observing a boundary, role or clock.

Compare the likelihood of a short prefix to that of a continuation of
the same length. No current response or future observation is inspected.
"""
from collections import Counter
from types import MappingProxyType

from phase_request_graph402 import OPS, _check_op


def learn(lines):
    first, following = Counter(), Counter()
    for line in lines:
        history = ()
        for index, op in enumerate(line):
            _check_op(op)
            if index < 3:
                first[history, op] += 1
                first[history, None] += 1
            if len(history) == 2:
                following[history, op] += 1
                following[history, None] += 1
            history = (*history[-1:], op)
    if not first or not following:
        raise ValueError('missing continuation')
    return tuple(map(MappingProxyType, (first, following)))


def probability(table, history, op):
    return (2*table.get((history, op), 0)+1)/(2*table.get((history, None), 0)+len(OPS))


def restart(table, history):
    first, following = table
    for width in range(1, min(3,len(history)-2)+1):
        odds = 1.0
        cut = len(history)-width
        for i in range(cut,len(history)):
            op = history[i]
            odds *= probability(first,history[cut:i],op)
            odds /= probability(following,history[i-2:i],op)
        if odds >= 19:
            return width
    return 0


class Detector:
    def __init__(self, models):
        if len(models) != 2:
            raise ValueError('two training tables required')
        self.models = models
        self.history = ()

    def observe(self, op):
        if op is None:
            self.history = ()
            return 0
        _check_op(op)
        self.history = (*self.history[-4:], op)
        a,b = (restart(m,self.history) for m in self.models)
        if a and a==b:
            self.history = self.history[-a:]
            return a
        return 0
