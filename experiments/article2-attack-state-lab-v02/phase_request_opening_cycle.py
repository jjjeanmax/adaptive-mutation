"""What can be preserved with a verified start and two opening histories?

This passive diagnostic does not establish purpose. Start completeness
must be attested by the receiver and is never inferred from an empty log.
"""
from typing import NamedTuple
from phase_request_opening_evidence import ConfirmedPair,OpeningEvidence,ALL,GAP


class ResultSet(NamedTuple):
    original: int
    prior: int
    known: int
    first_cycle: int
    any_retry: int
    no_start: int
    evidence: int


class OpeningCycle(OpeningEvidence):
    def __init__(self):
        super().__init__()
        self.leading=[True,True]
        self.initial=[False,False]

    def change(self,ended):
        if ended>self.cut:
            self.leading=[False,False]
            self.initial=[False,False]
        super().change(ended)

    def returned(self,receipt,cut):
        lane,issued,q,_,_,_=self.pending[receipt.token]
        prev=self.negative[lane]
        connected=(prev is None or prev[:2]==(q.service,q.before) and 0<issued-prev[2]<=GAP)
        super().returned(receipt,cut)
        if not connected or self.open[lane] is None:
            self.initial[lane]=False
        if q.method=='POST':
            self.initial[lane]=(self.leading[lane] and connected and
                                self.open[lane] is not None and self.state[lane] is not None)
        self.leading[lane]&=connected and self.negative[lane] is not None


class StartedPair(ConfirmedPair):
    def __init__(self,model,rules,*,start_verified=False):
        super().__init__(model,rules)
        self.evidence=OpeningCycle()
        self.start_verified=start_verified is True

    def intake(self,at,q,receipts=(),**kwargs):
        v=super().intake(at,q,receipts,**kwargs)
        if self.broken:
            return ResultSet(*([ALL]*6),0)
        pair=self.evidence
        active=bool(v.evidence&4)
        known=active and self.start_verified and None not in pair.state
        initial=known and all(pair.initial)
        retry=known and any(pair.state)
        def add(bit):
            return v.original|int(bit)
        return ResultSet(v.original,v.confirmed if self.start_verified else v.original,
                         add(known),add(initial),add(retry),v.original,
                         int(known)+2*int(initial)+4*int(retry))
