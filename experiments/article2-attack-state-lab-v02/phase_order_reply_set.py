"""Exact alternatives under loss of earlier replies to this serial task.

Only missing content is varied. An order error, a missing request or a
different task requires fresh binding by the surrounding adapter.
"""
from typing import NamedTuple
from phase_order_prior_reply import State, Posterior


class Envelope(NamedTuple):
    label: bool | None
    alternatives: int


INITIAL = State(None,None,0,False,None)


def advance(states,level,outside):
    if (type(outside) is not bool or not states or
            level is not None and (type(level) is not int or not 0<=level<=3)):
        raise ValueError('bad closed reply')
    result = set()
    for previous in states:
        if type(previous) is not State or previous.gap:
            raise ValueError('unresolved individual state')
        later = None if previous.age is None else min(4,previous.age+1)
        for x in range(4) if level is None else (level,):
            result.add(State(x,1 if x>=2 else later,max(previous.peak,x),False,outside))
    return frozenset(result)


def envelope(states,model,row):
    if type(model) is not Posterior or model.mode!='joint' or not states:
        raise ValueError('expected full-history model and possible states')
    result=set()
    for state in states:
        if type(state) is not State or state.gap:
            raise ValueError('unresolved state')
        result.add(model.predict(row,state)[2])
    return Envelope(next(iter(result)) if len(result)==1 else None,len(states))


class RobustHistory:
    """One reader per task. Calling begin records no data from the new reply."""

    def __init__(self,index,model):
        self.index,self.model = index,model
        self.states = frozenset((INITIAL,))
        self.position,self.pending = 1,None

    def begin(self,j,row):
        if self.pending is not None or type(j) is not int or j!=self.position:
            raise ValueError('unbound operation')
        answer=envelope(self.states,self.model,row)
        self.pending=row.outside
        return answer

    def close(self,j,reply):
        if self.pending is None or type(j) is not int or j!=self.position:
            raise ValueError('unbound reply')
        self.states=advance(self.states,self.index.strength(reply),self.pending)
        self.pending=None
        self.position+=1
