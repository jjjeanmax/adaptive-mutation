"""Passive two-client phase estimates using requested operation classes.

No output here authorizes action. The service adapter must supply the actual
requested class before execution. An unavailable class is distinct from a
known unregistered request. Keep one stream per fixed pair of serial tasks.
"""
from functools import lru_cache

from phase_request_two_lines import (ALL, SCALE, Alternatives, Joint,
                                     apply, describe, tree)

UNKNOWN, DESCRIBE, CATALOG, OPEN, FORWARD, READ_REMOTE, UNMAPPED = range(7)
COUNT = 7


def handler(method,path):
    """Adapter for the study's service contract, without object numbers."""
    if type(path) is not str or type(method) is not str or not path:
        return UNKNOWN
    if method=='GET':
        if path in ('/','/info'):
            return DESCRIBE
        if path=='/items' or path.startswith('/items/'):
            return CATALOG
        if path.startswith('/relay/'):
            return READ_REMOTE
    if method=='POST':
        if path=='/session':
            return OPEN
        if path in ('/handoff','/relay'):
            return FORWARD
    return UNMAPPED


# A composite key preserves the class in feasible histories. Only the
# quotient is a service key. It is used solely for equality tests.
@lru_cache(maxsize=16384)
def signature(history,method,service,kind):
    past = tuple((v,c,s//COUNT) for v,c,s in history)
    kinds = [kind]+[s%COUNT for _,_,s in reversed(history[-4:])]
    flags = tuple(int(i==x) for x in kinds+[-1]*(5-len(kinds)) for i in range(COUNT))
    return describe(past,method,service)+flags


WIDTH = len(signature((),'GET',0,UNKNOWN))


class HandlerHistory(Alternatives):
    def begin(self,at,method,service,kind):
        if type(kind) is not int or not 0<=kind<COUNT or type(service) is not int or service<0:
            return self.stop('input')
        if not super().begin(at,method,service*COUNT+kind):
            return set()
        # Align the two candidate histories by state, never across states.
        histories = {}
        for state,lane,past in self.open[2]:
            histories.setdefault(state,[None,None])[lane] = signature(past,method,service,kind)
        return {tuple(pair) for pair in histories.values()}


def selective(vote,cuts):
    mask,confidence = vote
    if mask.bit_count()!=1:
        return ALL
    return apply((mask,confidence),cuts[mask.bit_length()-1])


class HandlerPhase(Joint):
    """The same posterior mixture as 221 with an enriched description."""
    def __init__(self,model):
        self.phase = tree(model['phase'],6,WIDTH)
        self.owner = tree(model['owner'],2,2*WIDTH)
        self.common = model['threshold']
        self.cuts = tuple(model['cuts'])
        self.lookup = tuple(model['lookup'])
        if (len(self.cuts)!=6 or len(self.lookup)!=COUNT or self.lookup[0]!=ALL or
                not all(type(v) is int and 50<=v<=101 for v in (self.common,*self.cuts)) or
                not all(type(v) is int and v in (1,2,4,8,16,32,ALL) for v in self.lookup)):
            raise ValueError('bad handler model')
        self.tracker = HandlerHistory()

    def evidence(self,options,kind):
        if not options:
            return ALL,0
        if kind==UNKNOWN:
            # At least one registered class in the last four requests on
            # every still feasible line, otherwise even q0 is unsupported.
            for pair in options:
                for x in pair:
                    if x is not None and not any(
                            any(x[start+1:start+COUNT])
                            for start in range(WIDTH-4*COUNT,WIDTH,COUNT)):
                        return ALL,0
        return self.compare(options)[2]

    def decisions(self,options,kind):
        if not options:
            return (ALL,)*4
        vote = self.evidence(options,kind)
        return self.lookup[kind],apply(vote,81),apply(vote,self.common),selective(vote,self.cuts)

    def begin(self,at,method,service,kind):
        return self.decisions(self.tracker.begin(at,method,service,kind),kind)
