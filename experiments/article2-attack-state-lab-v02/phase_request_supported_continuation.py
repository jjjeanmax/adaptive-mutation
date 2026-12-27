"""Passive two-client estimator with independent comparisons on the same input.

All historical candidates survive. The only output that may change is the
one for the current observation. The two recommendations share evidence.
"""
from phase_request_competing_transfer import continuation, TAIL
from phase_request_unique_continuation import support, unique, challenge
from phase_request_set_refine import RefinedPhase, fixed, refine
from phase_request_order_bands import ALL, COUNT

NAMES = ('fixed','select','supported','combined','agree')
UNKNOWN = (ALL,)*len(NAMES)


def fuse(base,one,two):
    if any(type(x) is not int or not 1<=x<=ALL for x in (base,one,two)):
        return ALL,ALL
    if base.bit_count()==1:
        return base,base
    choices = {x for x in (one,two) if x!=base}
    if len(choices)!=1:
        return base,base
    proposal = next(iter(choices))
    if proposal.bit_count()!=1 or not base&proposal:
        return base,base
    return proposal,proposal if one==two else base


class SupportedContinuation(RefinedPhase):
    """One observer per session with an observable stream of serial returns."""
    def __init__(self,short,long,allowed,rules):
        super().__init__(short,long,allowed,'supported')
        self.rules = continuation(rules)

    def compare_at(self,at,method,service,kind):
        options = self.tracker.begin(at,method,service,kind)
        if not options:
            return UNKNOWN
        triple = fixed(options,kind,self.models)
        base = triple[0]
        if base.bit_count()==1:
            return (base,)*len(NAMES)
        other = refine(triple,self.allowed)[2]
        signs = {}
        for state,lane,hist in self.tracker.open[2]:
            tail = tuple(e[2]%COUNT for e in hist[-TAIL:])
            signs.setdefault(state,[None,None])[lane] = support(self.rules,tail,kind)
        slot = unique(signs.values())
        one = base
        if slot:
            selected = {(pair[slot-1],None) for pair in options}
            proposal = fixed(selected,kind,self.models)[0]
            one = challenge(base,proposal)[0]
        return base,one,other,*fuse(base,one,other)

    def begin(self,at,method,service,kind):
        row = self.compare_at(at,method,service,kind)
        return row[3],row[0]

    def closed(self,status):
        return self.tracker.closed(status)

    def returned(self,at,slot,status):
        return self.tracker.returned(at,slot,status)
