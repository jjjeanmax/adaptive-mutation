"""Passive transfer within observed coordinate support of an auxiliary sample."""
from functools import lru_cache

from phase_request_handler_history import signature, WIDTH
from phase_request_task_intake import UNKNOWN, operation
from phase_request_two_lines import ALL, DEPTH


class Domain:
    """Exact support and a product of its one-coordinate projections."""
    def __init__(self, examples):
        self.exact = frozenset(examples)
        if not self.exact or not all(type(x) is tuple and len(x)==WIDTH
                                     and all(type(v) is int for v in x)
                                     for x in self.exact):
            raise ValueError('auxiliary signatures')
        self.columns = tuple(map(frozenset,zip(*self.exact,strict=True)))

    def contains(self, vector):
        return (type(vector) is tuple and len(vector)==WIDTH and
                all(type(v) is int and v in allowed
                    for v,allowed in zip(vector,self.columns,strict=True)))


class Scoped:
    """Dispatch a complete model for one bound history, without changing its state."""
    def __init__(self, base, extra, domain, exact=False):
        if type(exact) is not bool:
            raise ValueError('expected boolean control')
        self.base = base
        self.extra = extra
        self.inside = domain.exact.__contains__ if exact else domain.contains

    def infer(self, history, method, service, kind):
        if type(history) is not tuple or len(history)>DEPTH or not operation(method,service,kind):
            return UNKNOWN
        x = signature(history,method,service,kind)
        chosen = self.extra if self.inside(x) else self.base
        return chosen.infer(history,method,service,kind)


def route(base,extra,domain,exact=False):
    """Select a predictor per possible input *before* any owner mixture."""
    if type(exact) is not bool:
        raise ValueError('expected boolean control')
    inside = domain.exact.__contains__ if exact else domain.contains

    @lru_cache(maxsize=16384)
    def predict(x):
        return extra(x) if inside(x) else base(x)
    return predict


def combined(original, fallback):
    """Combine AFTER all temporal and corroboration adjustments, for one request."""
    if any(type(m) is not int or not 1<=m<=ALL for m in (original,fallback)):
        return ALL
    return original | fallback
