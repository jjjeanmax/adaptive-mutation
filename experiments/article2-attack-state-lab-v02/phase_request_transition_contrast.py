"""Separate a transition hypothesis from the unmodified set of phases.

This is an experimental passive comparison. No result authorizes a change
to the service. Missing evidence of a change is not proof of no change.
"""
from typing import NamedTuple

from phase_request_checked_history import CheckedHistory
from phase_request_opening_scope import Q1, Q3, extensions


class Contrast(NamedTuple):
    original: int
    conditioned: int
    forced: int


def contrast(mask,call,at,trail,change):
    """Only try to refine the masked first read of a previously opened line."""
    if mask!=Q1|Q3 or call.method!='GET' or call.kind:
        return Contrast(mask,mask,mask)
    proof = extensions(trail,at,call.method,call.service,change)
    matched = proof.access==Q3 and not proof.changed
    return Contrast(mask,Q3 if matched else mask,Q3)


class TransitionHistory(CheckedHistory):
    def compare(self,at,q,receipts=(),*,notes=(),notice=None,change=None,proof=None):
        answer = self.begin(at,q,receipts,notes=notes,notice=notice,
                            change=change,proof=proof).current
        if self.broken or answer!=Q1|Q3:
            return Contrast(answer,answer,answer)
        entry = self.tracker.live.get(q.before)
        if entry is None or any(row[0]==entry[0] for _,_,row in self._closed):
            # A different request on this line at the same tick may have
            # consumed the first-read evidence before this request.
            return Contrast(answer,answer,
                            Q3 if q.method=='GET' and not q.kind else answer)
        return contrast(answer,q,at,self.kept.trails[entry[0]],change)
