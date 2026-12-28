"""Passive uncertainty over both hidden fields and equal-clock continuations.

Use this interface where Arrival.safe is required. CompletionArrival alone
only varies missing fields in the current already-bound prefix. Both assume
the same task line, prior binding, duration and evidence as the observer.
"""
from phase_request_arrival import Estimate
from phase_request_completion_set import CompletionArrival
from phase_request_direct import adjusted
from phase_request_relative_span import extend
from phase_request_two_lines import ALL, GAP


class ContinuationArrival(CompletionArrival):
    def _predict(self,q,at,change,proof):
        fixed = super()._predict(q,at,change,proof)
        t = self.tracker
        entry = t.live.get(q.before)
        if fixed.safe==ALL or entry is None or not self._complete:
            return fixed
        lane = entry[0]
        if len(self._verbs[lane])!=1:
            return fixed
        past,span,transfer = t._view(q,lane,at)
        if span is None:
            return fixed
        history = past if at-t.last[lane]<=GAP else ()
        cases = t.model.resolve(history,q.method,q.service,q.kind)
        cases = cases | {(q.kind,t.model.infer(history,q.method,q.service,q.kind))}
        # A following arrival can disable transfer alone or both tests.
        # Neither possibility can revoke the fixed current prediction.
        transfer = transfer and not any(prev[2][0]==lane for prev in self._closed)
        mask = fixed.safe
        for kind,pair in cases:
            call = q._replace(kind=kind)
            for age in ((None,span) if transfer else (None,)):
                mask |= adjusted(extend(pair,age),call,at,lane,self.kept,change)[0]
        return Estimate(fixed.current,mask,fixed.plain)
