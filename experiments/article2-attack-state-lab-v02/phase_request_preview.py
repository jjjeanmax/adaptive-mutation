"""Local read-only hypothesis for a live request under an executor-supplied key.

One trusted observer and server namespace per period. Caller records completed
queries in arrival order via Histories.commit. No automatic action is exposed.
"""
from typing import NamedTuple
from phase_request_history import ALL, Estimate, Query, applicable, predict, query_ok


class Proposal(NamedTuple):
    query: Query
    at: int
    answer: Estimate


def preview(history, model, observed, tick):
    answer = predict(*model,history.snapshot(tick,observed))
    return Proposal(observed,tick,answer)


def consume(proposal, active, issued, now, *, live):
    """The owner must read active independently, not copy it from the proposal."""
    if type(proposal) is not Proposal or not query_ok(active):
        return ALL
    result = proposal.answer
    if type(result) is not Estimate or type(result.phases) is not int or result.phases not in (1,2,4,8,16,32):
        return ALL
    return applicable(result,proposal.query,active,proposal.at,issued,now,live=live)
