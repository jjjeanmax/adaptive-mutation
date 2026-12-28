"""Passive diagnostic. An earlier unscoped retry can keep q0 possible.

The first-read rule stays with RegistrationHistory. Never remove a phase or
infer intent. The caller authenticates bindings, clock, and evidence streams.
"""
from typing import NamedTuple

from phase_request_continuation import ContinuationHistory
from phase_request_handler_history import CATALOG
from phase_request_two_lines import GAP, DEPTH


class Chain(NamedTuple):
    opened: int
    last: int
    key: str
    service: int
    scoped: bool
    reads: int = 0


class Alternatives(NamedTuple):
    original: int
    bounded: int
    sliding: int
    untrusted: int
    any_read: int
    # Support, even if the answer already contains q0 (bounded/sliding/untrusted).
    support: int


def compatible(chain,call,at):
    return (chain is not None and call.method=='GET' and call.kind==CATALOG
            and call.before==chain.key and call.service==chain.service
            and 0<at-chain.last<=GAP and chain.reads<DEPTH-1)


class RoutineChain(ContinuationHistory):
    """Use chain() for each intake, then close() once with the actual outcome."""
    def __init__(self,model,rules):
        super().__init__(model,rules)
        self._chains = [None,None]

    def _commit(self):
        # Only the previous tick is known to be complete. An overlapping batch
        # on one line cannot extend that line, even with two successful reads.
        batches = [[],[]]
        for call,result,row in self._closed:
            batches[row[0]].append((call,result,row[5]))
        tick = self.tracker.tick
        super()._commit()
        for lane,batch in enumerate(batches):
            if not batch:
                continue
            chain,self._chains[lane] = self._chains[lane],None
            if len(batch)!=1:
                continue
            call,result,witness = batch[0]
            registration = self._registrations[lane]
            if registration is not None and registration.first:
                self._chains[lane] = Chain(tick,tick,registration.key,
                                            registration.service,registration.scoped)
            elif (compatible(chain,call,tick) and witness is None and not result.joined
                  and result.after==call.before and result.status is not None
                  and 200<=result.status<300):
                self._chains[lane] = chain._replace(last=tick,reads=chain.reads+1)

    def chain(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        answer = self.continuation(at,q,receipts,notes=notes,notice=notice,
                                   change=change,proof=proof)
        mask = answer.joint
        if self.broken:
            return Alternatives(mask,mask,mask,mask,mask,0)
        t = self.tracker
        for lane,c in enumerate(self._chains):
            if c is None:
                continue
            if (change is not None and change.service==c.service and change.ended>=c.opened
                    or any(s.issued>=c.opened and s.reports&2 for s in self._slots[lane])):
                self._chains[lane] = None
        entry = t.live.get(q.before)
        flags = 0
        if entry is not None:
            lane = entry[0]
            c = self._chains[lane]
            if (not entry[3] or not compatible(c,q,at)
                    or any(row[0]==lane for _,_,row in self._closed)):
                self._chains[lane] = None
            elif c.reads:
                if not c.scoped:
                    flags |= 2
                if at-c.opened<=GAP:
                    flags |= 4 if c.scoped else 5
        return Alternatives(mask,mask|bool(flags&1),mask|bool(flags&2),
                            answer.untrusted|bool(flags&4),mask|int(q.method=='GET'),flags)
