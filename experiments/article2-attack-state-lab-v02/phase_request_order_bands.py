"""Passive two-line inference with a matched control for local order.

Input is limited to already closed operations and the current request class.
Prior evidence expires under the same policy as the short-history estimator.
No phase, task identity, path, clock or response to the open request is a feature.
"""
from functools import lru_cache

from phase_request_handler_history import (ALL, COUNT, HandlerHistory, HandlerPhase,
                                           WIDTH, signature)
from phase_request_two_lines import DEPTH, apply, tree
from phase_request_task_intake import UNKNOWN, operation

BANDS = ((4,12),(12,24),(24,48))
MODES = ('ordered','bag')
LENGTH = WIDTH+4*(DEPTH-4)
PAD = (-1,)*4


@lru_cache(maxsize=16384)
def ordered(history,method,service,kind):
    short = signature(history,method,service,kind)
    data = list(short)
    for verb,status,key in reversed(history[:-4][-44:]):
        data.extend((verb,status,key%COUNT,int(key//COUNT==service)))
    return tuple(data)+PAD*((LENGTH-len(data))//4)


@lru_cache(maxsize=16384)
def unordered(x):
    """Keep the original short summary, remove only within-band order."""
    out = list(x[:WIDTH])
    for start,stop in BANDS:
        entries = [x[j:j+4] for j in range(WIDTH+4*(start-4),WIDTH+4*(stop-4),4)]
        for entry in sorted(entries):
            out.extend(entry)
    return tuple(out)


def project(options,mode):
    if mode=='ordered':
        return options
    if mode!='bag':
        raise ValueError('history mode')
    return {tuple(None if x is None else unordered(x) for x in pair) for pair in options}


class OrderHistory(HandlerHistory):
    def begin(self,at,method,service,kind):
        if not super().begin(at,method,service,kind):
            return set()
        by_state = {}
        for state,lane,history in self.open[2]:
            by_state.setdefault(state,[None,None])[lane] = ordered(history,method,service,kind)
        return {tuple(v) for v in by_state.values()}


class OrderPhase(HandlerPhase):
    """Return two masks, calibrated threshold and fixed 0.81, even on gaps."""
    def __init__(self,model):
        self.mode = model['mode']
        self.common = model['threshold']
        if (self.mode not in MODES or type(self.common) is not int or
                not 50<=self.common<=101 or model['length']!=LENGTH):
            raise ValueError('order model')
        self.phase = tree(model['phase'],6,LENGTH)
        self.owner = tree(model['owner'],2,2*LENGTH)
        self.tracker = OrderHistory()

    def decisions(self,options,kind):
        vote = self.evidence(project(options,self.mode),kind)
        return apply(vote,self.common),apply(vote,81)

    def infer(self,history,method,service,kind):
        """For TaskStream only. History is maintained by its validated ledger."""
        if history is None or not operation(method,service,kind):
            return UNKNOWN
        return self.decisions({(ordered(history,method,service,kind),None)},kind)
