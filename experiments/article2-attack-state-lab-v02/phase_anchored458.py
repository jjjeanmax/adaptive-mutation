"""Preserve the observed operation when the previous task history is noisy."""
from functools import lru_cache
from types import MappingProxyType
from phase_marginal447 import maximum
from phase_neighbour455 import Neighbourhood, WIDTH, validate, views, NAMES as BASE

NAMES = ('either','prior_gap','suffix','anchored','consensus')
MIN_DEPTH = 3


def windows(h):
    # A new generation with <3 completions must not match a mature task.
    depth = min(MIN_DEPTH,len(h))
    for k in range(len(h),depth-1,-1):
        yield h[len(h)-k:]


class Anchored:
    """No clock, actor ID, previous answer, role, or status of the current call."""
    def __init__(self, examples, legacy):
        samples = list(examples)
        if not samples:
            raise ValueError('missing training')
        parent = Neighbourhood(samples,legacy)
        counts = {}
        for history,op,q in samples:
            for tail in windows(history):
                for key in views(tail,op):
                    if key[1] is not None:
                        counts.setdefault(key,[0]*6)[q] += 1
        table = self.table = MappingProxyType({k:tuple(v) for k,v in counts.items()})

        @lru_cache(maxsize=16384)
        def predict(h,op):
            old = parent.issue(h,op)
            either,gap,base = (old[BASE.index(k)] for k in ('either','prior_gap','returns'))
            # A longer approximate suffix can disagree with a shorter exact one.
            exact = near = 0
            for tail in windows(h):
                votes = table.get((tail,op))
                if votes:
                    exact = maximum(votes)
                    break
                if not near:
                    total = [0]*6
                    for key in views(tail,op):
                        if key[1] is None or key[0]==tail:
                            continue
                        masked = table.get(key)
                        if masked:
                            for q,n in enumerate(masked):
                                total[q] += n
                    near = maximum(total)
            suffix = exact or base
            anchored = near or suffix
            return either,gap,suffix,anchored,suffix | anchored

        self._predict = predict

    def issue(self, h, op):
        validate(h,op)
        return self._predict(h,op)
