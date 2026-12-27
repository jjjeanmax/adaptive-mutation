"""Passive combination of fixed masks. No phase label is supplied at inference."""
from functools import reduce
from operator import or_

from phase_request_handler_history import HandlerPhase, WIDTH
from phase_request_order_bands import ALL, OrderHistory, OrderPhase, ordered
from phase_request_task_intake import operation


def valid(triple):
    return (type(triple) is tuple and len(triple)==3 and
            all(type(x) is int and 0<x<=ALL for x in triple))


def combine(triple):
    if not valid(triple):
        return ALL,ALL
    voters = [x for x in triple if x!=ALL]
    union = reduce(or_,voters,0) or ALL
    majority = 0
    for i,x in enumerate(voters):
        for y in voters[:i]:
            majority |= x & y
    return majority or union,union


class Expansion:
    def __init__(self,table):
        self.table = {}
        for row in table:
            if type(row) not in (tuple,list) or len(row)!=4:
                raise ValueError('expansion row')
            triple,extra = tuple(row[:3]),row[-1]
            if (not valid(triple) or type(extra) is not int or not 0<=extra<=ALL
                    or triple in self.table or extra&combine(triple)[0]):
                raise ValueError('invalid expansion')
            self.table[triple] = extra

    def apply(self,triple):
        if not valid(triple):
            return ALL
        base,union = combine(triple)
        return union if triple not in self.table else base|self.table[triple]


def fixed(options,kind,models):
    short,seq,bag = models
    reduced = {tuple(None if x is None else x[:WIDTH] for x in pair) for pair in options}
    return (short.decisions(reduced,kind)[1],seq.decisions(options,kind)[1],
            bag.decisions(options,kind)[1])


class ExpandedPhase:
    """Issue a mask per request, including unobserved, expired or invalid states."""
    def __init__(self,short,long,table):
        self.models = (HandlerPhase(short),OrderPhase(long['ordered']),OrderPhase(long['bag']))
        if (self.models[1].mode,self.models[2].mode)!=('ordered','bag'):
            raise ValueError('model order')
        self.expansion = Expansion(table)
        self.tracker = OrderHistory()

    def begin(self,at,method,service,kind):
        options = self.tracker.begin(at,method,service,kind)
        return self.expansion.apply(fixed(options,kind,self.models))

    def infer(self,history,method,service,kind):
        if history is None or not operation(method,service,kind):
            return ALL
        options = {(ordered(history,method,service,kind),None)}
        return self.expansion.apply(fixed(options,kind,self.models))
