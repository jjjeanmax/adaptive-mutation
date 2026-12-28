"""Passive diagnostic for the first read after a repeated registration.

A generic negative result need not mean a denied access check. The caller
must separately attest the source and meaning of each such bit. This layer
only *adds* the routine alternative. It never asserts that a task is benign.
"""
from typing import NamedTuple

from phase_request_handler_history import OPEN
from phase_request_transition_contrast import TransitionHistory
from phase_request_two_lines import GAP


class Registration(NamedTuple):
    at: int
    service: int
    key: str
    retry: bool
    scoped: bool
    first: bool


class Options(NamedTuple):
    conditioned: int
    scoped: int
    untrusted: int
    any_read: int


def update(previous, at, call, result, witness, checked):
    """Call only for a closed, validated record. No inferred status codes."""
    if call.method!='POST' or call.kind not in (0,OPEN):
        return None
    if call.kind!=OPEN and witness is None:
        return None
    if result.after==call.before:
        if witness is True or (result.status is not None and 200<=result.status<300):
            return None
        scoped = checked and witness is False and result.status in (None,401)
        return Registration(at,call.service,result.after,True,scoped,False)
    if (previous is None or not previous.retry or previous.service!=call.service
            or not 0<at-previous.at<=GAP or previous.key!=call.before
            or witness is not True or result.status not in (None,200)):
        return None
    return Registration(at,call.service,result.after,False,previous.scoped,True)


class RegistrationHistory(TransitionHistory):
    def __init__(self,model,rules):
        super().__init__(model,rules)
        self._registrations = [None,None]
        self._raw = []

    def _commit(self):
        if self._closed:
            if len(self._raw)!=len(self._closed):
                raise ValueError('incomplete source history')
            for lane in range(2):
                batch = [raw for raw,(_,_,row) in zip(self._raw,self._closed,strict=True)
                         if row[0]==lane]
                if batch:
                    self._registrations[lane] = (update(self._registrations[lane],
                        self.tracker.tick,*batch[0]) if len(batch)==1 else None)
            self._raw.clear()
        super()._commit()

    def close(self,result,witness=None,*,size=None,access_source=False):
        if type(access_source) is not bool:
            raise ValueError('source flag')
        call = self.pending
        proof = super().close(result,witness,size=size)
        if not self.broken:
            self._raw.append((call,result,witness,access_source))
        return proof

    def options(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        mask = self.compare(at,q,receipts,notes=notes,notice=notice,
                            change=change,proof=proof).conditioned
        if self.broken or q.method!='GET':
            return Options(mask,mask,mask,mask)
        entry = self.tracker.live.get(q.before)
        state = self._registrations[entry[0]] if entry is not None else None
        match = (state is not None and state.first and state.service==q.service
                 and state.key==q.before and 0<at-state.at<=GAP
                 and not any(row[0]==entry[0] for _,_,row in self._closed))
        return Options(mask,mask|1 if match and not state.scoped else mask,
                       mask|1 if match else mask,mask|1)
