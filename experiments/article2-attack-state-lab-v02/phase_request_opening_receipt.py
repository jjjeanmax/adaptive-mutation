"""Restricted passive refinement at the receiver, before consuming a request."""
from typing import NamedTuple
from phase_request_ordered_receiver import Receiver, Ticket
from phase_request_handler_history import OPEN, COUNT
from phase_request_two_lines import ALL


class BoundEstimate(NamedTuple):
    original: int
    receipt: int
    agreement: int


def choose(observer, ticket, previous, proof=None):
    """Assume one immutable task per verified stream in the local trial.

    A receipt can help only on the next call after opening. It is not
    evidence of authorization, role or purpose. Never use a later record.
    """
    if (type(observer) is not Receiver or observer.broken or type(ticket) is not Ticket
            or ticket is not observer.pending or observer.received is None
            or type(previous) is not int or not 1<=previous<=ALL):
        return BoundEstimate(ALL,ALL,ALL)
    unchanged = BoundEstimate(previous,previous,previous)
    q = ticket.query
    if (previous != ALL or not ticket.linked or proof is None
            or observer.receipts.get(q.before) is not proof
            or observer.active.get(q.before) is not proof[0]
            or proof[1]>=ticket.order or ticket.at!=observer.tick):
        return unchanged
    # No extrapolation across a missing or contradictory opening.
    history = proof[0].history
    if (not history or history[-1]!=(1,1,q.service*COUNT+OPEN) or
            not q.kind or q.method!='GET'):
        return unchanged
    tree, _, sequential, _ = ticket.results[4:8]
    if tree.bit_count()!=1:
        return unchanged
    return BoundEstimate(previous,tree,tree if tree==sequential else previous)
