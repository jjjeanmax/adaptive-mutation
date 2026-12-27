"""Restore past task spans only *after* successful group closure.

A late receipt informs subsequent choices, never the estimate already
published for its own request. The fast path remains identical to PaceQueue.
"""
from phase_request_relative_span import PaceQueue, update


def confirmed(jobs,at,prior,pending,receipts):
    """The underlying queue has validated order, IDs, job scope and counts."""
    methods = [set(),set()]
    uncertain = set()
    for q,(_,_,late) in zip(pending,receipts,strict=True):
        if q.claim is None or q.endpoint is None:
            task = late
        elif q.claim==q.endpoint:
            task = q.claim
        else:
            uncertain.update((q.claim,q.endpoint))
            continue
        methods[jobs.index(task)].add(q.method)
    result = []
    for job,verbs,series in zip(jobs,methods,prior,strict=True):
        if job in uncertain or len(verbs)>1:
            result.append(None)
        elif verbs:
            result.append(update(series,next(iter(verbs)),at))
        else:
            result.append(series)
    return tuple(result)


class RecoveredPace(PaceQueue):
    def close(self,group):
        if self.fast_lanes is not None:
            return super().close(group)
        pending = self.pending
        prior = self.series
        if not super().close(group):
            return False
        self.series = confirmed(self.jobs,self.tick,prior,pending,group)
        return True
