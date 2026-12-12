"""Causally feed a primary-only and dual-path decision stream, with external output."""
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from workflow_queue_v2 import stream

FIELDS=("a","b","a_depth","b_depth")
NOW=time.monotonic_ns
FINAL_TICK=350*stream.PERIOD_NS
MODES=("primary","dual")


def select(receipt, enrolled):
    """[lo, received, errno, observed SID, epoch, optional actual queue counts]."""
    ok=receipt[2]==0 and tuple(receipt[3:5])==tuple(enrolled)
    if ok:
        counts=receipt[5:]
        if (len(counts)!=4 or any(type(v) is not int or v<0 for v in counts)
                or counts[2]>counts[0] or counts[3]>counts[1]):
            raise ValueError("invalid bound source counters")
    else:
        counts=[None]*4
    return ok,dict(zip(FIELDS,counts))


class ParallelEstimator:
    def __init__(self, sealed, binding, enrolled, emit):
        self.binding=binding
        self.enrolled=enrolled
        self.origin=binding[-1]
        self.engines={m:stream.Issuance(sealed.model,sealed.policy,binding) for m in MODES}
        self.emit=emit
        self.dispatches=[]

    def writer(self, mode):
        def write(row):
            if row["tick_ns"]<=self.origin+FINAL_TICK:
                # The actual immediate delivery pipe is supplied by the caller.
                self.emit(mode,row)
        return write

    def accept(self,mode,slot,receipt):
        ok,counts=select(receipt,self.enrolled)
        ingress=NOW()
        sample=dict(slot=slot,lower_ns=self.origin+receipt[0],received_ns=self.origin+receipt[1],ok=ok,**counts)
        outcome=self.engines[mode].receive(self.binding,sample,ingress,self.writer(mode))
        if outcome not in ("accepted","reset_failed_receipt","reset_stale_receipt"):
            raise ValueError(outcome)
        self.dispatches.append([mode,slot,ingress-self.origin,outcome])

    def primary(self,slot,receipt):
        self.accept("primary",slot,receipt)
        matches,_=select(receipt,self.enrolled)
        if matches:
            self.accept("dual",slot,receipt)
        return matches

    def backup(self,slot,receipt,primary_matched):
        if not primary_matched:
            self.accept("dual",slot,receipt)

    def advance(self):
        for mode,state in self.engines.items():
            state.advance(NOW(),self.writer(mode))
