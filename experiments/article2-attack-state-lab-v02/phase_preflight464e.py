"""Inference on an enrolled serial line with an authenticated current slot.

The service submits the operation on receipt. There is no current status
until finish(). The caller must retire this instance when the slot changes.
"""
from functools import lru_cache
from math import fsum
from phase_forward464c import report
from phase_request_graph402 import _check_op,_check_code


class Emissions:
    def __init__(self,model,lines):
        tokens={op:set() for row in lines for op,c,q in row}
        for row in lines:
            for op,c,q in row:
                tokens[op].add(c)

        @lru_cache(maxsize=16384)
        def options(v,op,code):
            choices=tokens.get(op,())
            if not choices or code is not None and code not in choices:
                return ()
            use=sorted(choices) if code is None else [code]
            return tuple(edge for k in use for edge in model.advance(v,(op,k)))
        self.options=options


def infer(options,states,op,code):
    pr=[0.0]*6
    new={}
    for v,p in states.items():
        for state,q,w in options(v,op,code):
            mass=p*w
            pr[q]+=mass
            new[state]=new.get(state,0)+mass
    z=fsum(new.values())
    if not z:
        return {None:1.0},(63,63,(1/6,)*6)
    return {v:w/z for v,w in new.items()},report(pr)


class Observer:
    """Optional precomputation before the next request, without a clock feature."""
    def __init__(self,model,*,ready=False):
        self.options=model.options
        self.ready=ready
        self.states={None:1.0}
        self.waiting=None
        self.prepare()

    def prepare(self):
        if self.ready:
            self.table={op:infer(self.options,self.states,op,None) for op in 'GDCRXOHJ'}

    def begin(self,op):
        _check_op(op)
        if self.waiting is not None:
            raise ValueError('prior call is unfinished')
        predicted,r=self.table[op] if self.ready else infer(self.options,self.states,op,None)
        self.waiting=(op,predicted)
        return r

    def finish(self,code):
        _check_code(code)
        if self.waiting is None:
            raise ValueError('no active request')
        op,predicted=self.waiting
        if code is None:
            self.states=predicted
        else:
            self.states=infer(self.options,self.states,op,code)[0]
        self.waiting=None
        self.prepare()
