"""Passive context controls. The dispatch channel does not attest intent."""
from collections import Counter
from functools import lru_cache

from phase_completion_context445 import Context, Stream as Parent, top
from phase_request_graph402 import _check_op

RULES = ('reference','forecast','backoff','method','group','same')


def features(history, op):
    _check_op(op)
    return ('POST' if op in 'OHJ' else 'GET',
            next(group for group in ('GD','CX','O','HJ','R') if op in group),
            bool(history and history[-1]==op))


class Dispatch(Context):
    def __init__(self):
        super().__init__()
        self.labels = {}

    def add(self, history, op, phase):
        super().add(history,op,phase)
        for start in range(max(len(history),1)):
            suffix = history[start:]
            if None not in suffix:
                for i,key in enumerate(features(suffix,op)):
                    self.labels.setdefault((suffix,i,key),Counter())[phase] += 1

    def freeze(self, reference):
        exact = super().freeze(reference)
        table = {k:top(v) for k,v in self.labels.items()}

        @lru_cache(maxsize=16384)
        def answer(history, op):
            base, forecast, _, backoff, _, _ = exact(history,op)
            h = tuple(k for (k,_),_ in history)
            if history and history[-1][0][1] and reference.eligible(tuple((k,None) for k in h)):
                visible = (2,2,2)
            else:
                visible = tuple(table.get((h,i,key),forecast)
                                for i,key in enumerate(features(h,op)))
            return (base,forecast,backoff,*visible)
        return answer


Stream = Parent
