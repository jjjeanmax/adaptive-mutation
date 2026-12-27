"""Passive two-client estimates with uniqueness required across histories.

The empirical continuation relation can challenge a phase choice at intake.
It never rewrites older observations, the pending lines or the return matcher.
The last field is a diagnostic bitset of candidate slots, not a phase.
"""
from functools import lru_cache

from phase_request_competing_transfer import CompetingTransfer, TAIL
from phase_request_handler_history import HandlerPhase, signature, COUNT, FORWARD
from phase_request_prior_transfer import CROSS, AMBIGUOUS
from phase_request_two_lines import GAP, ALL
from phase_request_relative_span import extend

NAMES = ('base','unique','fixed','fixed_select','fixed_union',
         'common','common_select','common_union')
UNKNOWN = (ALL,)*len(NAMES)+(0,)


def challenge(base, candidate):
    """Narrow a set, or flag a conflict of singletons in the union control."""
    if candidate.bit_count()==1:
        if base&candidate:
            return candidate,candidate
        if base.bit_count()==1:
            return base,base|candidate
    return base,base


def support(table, tail, kind):
    if not tail or not kind or 0 in tail:
        return 0
    yes = no = True
    for n in range(1,len(tail)+1):
        row = table.get(tail[-n:])
        if not row or row[0]<2:
            return 0
        yes &= bool(row[1]&(1<<kind))
        no &= not row[3]&(1<<kind)
    return 1 if yes else -1 if no else 0


def unique(options):
    """Use one supported slot with no competing or unknown free line."""
    result = 3
    for signs in options:
        mask = 0
        for slot,v in enumerate(signs):
            if v==0:
                return 0
            if v==1:
                mask |= 1<<slot
        if mask not in (1,2):
            return 0
        result &= mask
    return result if result in (1,2) else 0


class UniqueContinuation(CompetingTransfer):
    def __init__(self, spec, rows, capacity=256):
        super().__init__(spec,rows,capacity)
        self.mixture = HandlerPhase(spec)
        table = self.rules

        @lru_cache(maxsize=4096)
        def classify(tail,kind):
            return support(table,tail,kind)
        self.classify = classify

    def sole_transfer(self, at, start, method, service, kind):
        if method!='POST' or kind!=FORWARD:
            return False
        candidates = set()
        for state,lane,hist,series in self.pending[3]:
            line = state[lane]
            if (line.prior!=2 or line.stamp>=start or not 0<at-line.stamp<=GAP):
                continue
            candidates.add(lane)
            if extend(self.model.infer(hist,method,service,kind),series)[0]!=AMBIGUOUS:
                return False
        # Every state admitting a request must have that same eligible slot.
        if len(candidates)!=1:
            return False
        lane = next(iter(candidates))
        for state,i,_,_ in self.pending[3]:
            line = state[lane]
            if (line.pending or line.prior!=2 or line.stamp>=start or not 0<at-line.stamp<=GAP):
                return False
        return True

    def begin(self, at, start, method, service, kind):
        old = super().begin(at,start,method,service,kind)
        if self.reason:
            return UNKNOWN
        base = old[0]
        safe = base
        if base!=old[-1] and self.sole_transfer(at,start,method,service,kind):
            safe = CROSS
        pairs,signs = {},{}
        for state,lane,hist,_ in self.pending[3]:
            pairs.setdefault(state,[None,None])[lane] = signature(hist,method,service,kind)
            tail = tuple(e[2]%COUNT for e in hist[-TAIL:])
            signs.setdefault(state,[None,None])[lane] = self.classify(tail,kind)
        slot = unique(signs.values())
        options = {tuple(p) for p in pairs.values()}
        _,fixed,common,_ = self.mixture.decisions(options,kind)
        left = right = ALL
        if slot:
            selected = {(pair[slot-1],None) for pair in options}
            _,left,right,_ = self.mixture.decisions(selected,kind)
        return (base,safe,fixed,*challenge(fixed,left),common,*challenge(common,right),slot)

    def estimate(self, at, start, method, service, kind):
        """Return a phase set even on a clock or capacity error."""
        return self.begin(at,start,method,service,kind)[1]
