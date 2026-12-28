"""Preserve q0 when two tasks have the same confirmed opening history.

Defensive hypothesis only. One uninterrupted observation period per pair of
tasks, a known start for both, and one independently authenticated source
of access outcomes. The source must bind to the exact earlier operation.
"""
from typing import NamedTuple

from phase_request_paired_history import Pair, PairedHistory, GAP, OPEN
from phase_request_two_lines import ALL


class Prediction(NamedTuple):
    original: int
    prior: int
    visible: int
    confirmed: int
    retries: int
    initial: int
    evidence: int


class OpeningEvidence(Pair):
    def __init__(self):
        super().__init__()
        self.started=[False,False]
        self.negative=[None,None]
        # None = unavailable, 0 = known first, 1 = retry, 2 = recovered retry.
        self.state=[None,None]
        self.cut=-1

    def change(self,ended):
        if ended>self.cut:
            self.cut=ended
            self.state=[None,None]
            self.negative=[None,None]

    def returned(self,receipt,cut):
        lane,issued,q,_,result,access=self.pending[receipt.token]
        last=self.last[lane]
        first=not self.started[lane]
        self.started[lane]=True
        prior=self.negative[lane]
        super().returned(receipt,cut)
        self.negative[lane]=None
        if issued<=self.cut or last>=issued or result.joined:
            self.state[lane]=None
            return
        if q.method=='POST':
            self.state[lane]=None
            if (q.kind in (0,OPEN) and result.status in (None,401)
                    and access is False and q.before==result.after):
                complete=q.kind==OPEN and result.status==401
                self.negative[lane]=(q.service,q.before,receipt.stamp,complete)
            elif self.open[lane] is not None:
                if first:
                    self.state[lane]=0
                elif (prior is not None and prior[:2]==(q.service,q.before)
                      and 0<issued-prior[2]<=GAP):
                    self.state[lane]=1 if prior[3] else 2
        elif self.open[lane] is None:
            self.state[lane]=None

    def compatible(self):
        left,right=self.state
        initial=left==right==0
        complete=left==right==1
        retries=left in (1,2) and right in (1,2)
        return initial,complete,retries


class ConfirmedPair(PairedHistory):
    def __init__(self,model,rules):
        super().__init__(model,rules)
        self.evidence=OpeningEvidence()

    def intake(self,at,q,receipts=(),*,change=None,**kwargs):
        if change is not None:
            self.evidence.change(change.ended)
        row=super().intake(at,q,receipts,change=change,**kwargs)
        if self.broken:
            return Prediction(*([ALL]*6),0)
        base=row.original
        initial,complete,retries=self.evidence.compatible()
        def add(bit):
            return base | int(bool(row.evidence&4) and bit)
        flags=(row.evidence&4)+int(initial)+2*int(retries)+8*int(complete)
        return Prediction(base,row.symmetric,add(initial or complete),add(initial or retries),
                          add(retries),add(initial),flags)
