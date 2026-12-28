"""Evaluate live, row-specific comparisons and recheck them at actual use.

One generation per binding. The owner's transaction must hold the row and
the assignment from the final check through the conditional update.
No phase, authorization or harmful intent is inferred from this evidence.
"""
from typing import NamedTuple
from phase_consumer_revision import (BOTH, ConsumerEstimate, Evidence, Scope,
                                     Snapshot, Waiting, combine, identify)
from phase_request_history import key


class Comparison(NamedTuple):
    scope: Scope
    slot: str
    observed: int
    mismatch: bool


class BindingView(NamedTuple):
    evidence: Evidence
    comparison: Comparison


class Assessment(NamedTuple):
    use: int
    current: bool
    reason: str


def forecast(scope,call,at,views):
    if type(views) is not tuple or len(views)!=1 or type(views[0]) is not BindingView:
        return BOTH
    item,comp = views[0]
    if (type(item) is not Evidence or type(comp) is not Comparison or type(scope) is not Scope
            or type(comp.scope) is not Scope or type(comp.observed) is not int
            or comp.mismatch is not True or not key(comp.slot) or comp.scope!=scope
            or any(type(x) is not type(y) for x,y in zip(comp.scope,scope))):
        return BOTH
    use = identify(scope,call,at,(item,))
    if use==BOTH:
        return BOTH
    w = item.waiting
    if (comp.slot!=w.slot or comp.observed!=w.observed.compared
            or not item.assignment.issued < comp.observed <= w.observed.sampled):
        return BOTH
    return use


def recheck(scope,call,at,views,original,prior,issued):
    """Report a fresh result separately. Never revive an unknown verdict."""
    result = forecast(scope,call,at,views)
    if result==BOTH:
        return Assessment(BOTH,False,'unverified')
    now = views[0].evidence
    if not (type(issued) is int and issued<now.owner.sampled
            and issued<now.waiting.observed.sampled and issued<now.assignment.received):
        return Assessment(BOTH,False,'stale')
    if type(original) is not BindingView or type(prior) is not int or prior not in (1,2):
        return Assessment(result,False,'no_prior')
    then = original.evidence
    if (type(then) is not Evidence or type(then.waiting) is not Waiting
            or type(then.waiting.observed) is not Snapshot):
        return Assessment(result,False,'invalid_prior')
    if forecast(scope,call,issued,(original,))!=prior:
        return Assessment(result,False,'superseded')
    # The original comparison, task and conditional authorization must match.
    current = views[0]
    if (result!=prior or original.comparison!=current.comparison
            or then.assignment!=current.evidence.assignment._replace(
                received=then.assignment.received)
            or then.waiting.slot!=current.evidence.waiting.slot
            or then.waiting.call!=call or then.waiting.scope!=scope
            or then.waiting.observed.link!=current.evidence.waiting.observed.link
            or frozenset(then.owner.rows)!=frozenset(current.evidence.owner.rows)):
        return Assessment(result,False,'superseded')
    return Assessment(result,True,'unchanged')


class VersionedEstimate(ConsumerEstimate):
    """Call forecast and observe_version on the same immutable prefix."""
    def observe_version(self,at,q,receipts=(),*,scope=None,views=(),require_revision=False,**kwargs):
        original = super().estimate(at,q,receipts,**kwargs)
        use = BOTH if self.broken else forecast(scope,q,at,views)
        return combine(original,use,require_revision=require_revision)
