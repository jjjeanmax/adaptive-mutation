"""Passive diagnostic for a first observed opening followed by sustained reads.

An open registration alone does not establish assignment, purpose, or integrity.
Each adapter stream starts with two empty immutable task lines. The caller must
authenticate and time the external binding receipts and any outcome notes.
"""
from typing import NamedTuple

from phase_request_handler_history import OPEN
from phase_request_routine_chain import Chain, RoutineChain, compatible
from phase_request_two_lines import GAP


class Reading(NamedTuple):
    baseline: int
    possible: int
    received: int
    forced_control: int
    support: int


class OpeningSeries(RoutineChain):
    """The first POST per line is the only candidate. No restart after a gap."""

    def __init__(self,model,rules):
        super().__init__(model,rules)
        self._posted = [False,False]
        self._initial = [None,None]

    def _commit(self):
        lanes = [[],[]]
        # RegistrationHistory stores the pre-recovery observations. The closed
        # records may have an inferred OPEN class and a representative 200.
        for raw,(_,_,row) in zip(self._raw,self._closed,strict=True):
            lanes[row[0]].append(raw[:3])
        tick = self.tracker.tick
        super()._commit()
        for lane,batch in enumerate(lanes):
            if not batch:
                continue
            first = not self._posted[lane]
            self._posted[lane] |= any(q.method=='POST' for q,_,_ in batch)
            chain,self._initial[lane] = self._initial[lane],None
            if len(batch)!=1:
                continue
            q,result,witness = batch[0]
            if result.joined:
                continue
            if (first and q.method=='POST' and q.kind==OPEN and witness is True
                    and result.status==200 and result.after!=q.before):
                self._initial[lane] = Chain(tick,tick,result.after,q.service,False)
            elif (compatible(chain,q,tick) and witness is None and q.before==result.after
                  and result.status is not None and 200<=result.status<300):
                self._initial[lane] = chain._replace(last=tick,reads=chain.reads+1)

    def chain(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        mask = super().chain(at,q,receipts,notes=notes,notice=notice,
                             change=change,proof=proof).bounded
        if self.broken:
            return Reading(mask,mask,mask,mask,0)
        for lane,c in enumerate(self._initial):
            if c is not None and (
                    at-c.opened>GAP or
                    (change is not None and change.service==c.service and change.ended>=c.opened)
                    or any(s.issued>=c.opened and s.reports&2 for s in self._slots[lane])):
                self._initial[lane] = None
        entry = self.tracker.live.get(q.before)
        flags = 0
        if entry is not None:
            lane = entry[0]
            c = self._initial[lane]
            if (not entry[3] or not compatible(c,q,at)
                    or any(row[0]==lane for _,_,row in self._closed)):
                self._initial[lane] = None
            elif c.reads:
                slot = self._slots[lane][-1]
                flags = 3 if slot.issued==c.last and slot.reports==1 else 1
        return Reading(mask,mask|bool(flags),mask|bool(flags&2),
                       1 if flags else mask,flags)
