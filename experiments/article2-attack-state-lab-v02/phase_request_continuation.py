"""Passive POST continuation hypotheses. No synthetic handler is inserted.

A service-specific format table is for completed observations only. Inferring
the purpose of an operation from an earlier transfer is experimental and may
be wrong, even if both requests really are transfers.
"""
from typing import NamedTuple

from phase_request_registration_history import RegistrationHistory
from phase_request_handler_history import COUNT, FORWARD
from phase_request_two_lines import GAP, METHOD


CROSS = 1 << 4
CHOICES = 1 | CROSS | (1 << 5)


class Continuation(NamedTuple):
    original: int
    joint: int
    transfer_only: int
    tree_only: int
    untrusted: int


def previous_transfer(tracker, slots, lane, q, at, change):
    """Use only the immediately previous singleton on this line."""
    last = tracker.last[lane]
    if (tracker.transfer[lane]!=last or not 0<at-last<=GAP
            or not slots or slots[-1].issued!=last or slots[-1].after!=q.before
            or not tracker.past[lane] or tracker.past[lane][-1]!=(
                METHOD['POST'],1,q.service*COUNT+FORWARD)):
        return False
    # Equal times give no reliable ordering.
    return not (change is not None and change.service==q.service and change.ended>=last)


class ContinuationHistory(RegistrationHistory):
    def continuation(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        answer = self.options(at,q,receipts,notes=notes,notice=notice,
                              change=change,proof=proof)
        mask = answer.scoped
        plain = Continuation(mask,mask,mask,mask,answer.untrusted)
        if self.broken or mask!=CHOICES or q.method!='POST' or q.kind!=0:
            return plain
        t = self.tracker
        entry = t.live.get(q.before)
        if not self._complete or entry is None or not entry[3]:
            return plain
        lane = entry[0]
        if (not 0<at-t.last[lane]<=GAP or self._verbs[lane]!={'POST'}
                or any(row[0]==lane for _,_,row in self._closed)):
            return plain
        tree = t.model.infer(t.past[lane],q.method,q.service,q.kind)[0]==CROSS
        support = previous_transfer(t,self._slots[lane],lane,q,at,change)
        return Continuation(mask,CROSS if tree and support else mask,
                            CROSS if support else mask,CROSS if tree else mask,
                            CROSS if tree and support and answer.untrusted==mask
                            else answer.untrusted)
