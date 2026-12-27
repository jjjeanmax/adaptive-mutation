"""Passive two-task inference for a holder with separate source and service logs."""
from phase_request_direct import DirectHistory, adjusted
from phase_request_early_history import join
from phase_request_opening_scope import outcome
from phase_request_opening_line import Retained
from phase_request_task_intake import UNKNOWN
from phase_request_worker_history import GAP


class PairedHistory(DirectHistory):
    """Apply each refinement to its own hypothesis before taking a union."""
    def estimate(self, kept, at, calls, receipts, lanes, notice, change):
        work = self._register(at, calls, receipts, notice)
        comparable = (len(work)==1 and len(self.live)==2 and
                      all(e[3] for e in self.live.values()) and
                      all(0 < at-t <= GAP for t in self.last))
        result = []
        for item, proof in zip(work, lanes, strict=True):
            lane, q = item.confirmed, item.call
            if lane < 0 or item.context[lane] is None:
                result.append(UNKNOWN)
                continue
            if proof >= 0 and proof != lane:
                pair = self._alternative(q, proof, at) if comparable else UNKNOWN
                result.append(adjusted(pair, q, at, proof, kept, change))
                continue
            own = self._infer(q, *item.context[lane])
            pair = adjusted(own, q, at, lane, kept, change)
            if comparable and proof < 0:
                other = self._alternative(q, 1-lane, at)
                pair = join(pair, adjusted(other, q, at, 1-lane, kept, change))
            result.append(pair)
        return tuple(result)


def close_group(tracker, kept, at, calls, results, witnesses):
    """Resolve chained key rotations only after all forecasts for this tick."""
    tracker.reconcile(calls, results)
    lineage = {name: entry[0] for name,entry in tracker.live.items()}
    rows = []
    for q,r,bit in reversed(list(zip(calls,results,witnesses,strict=True))):
        lane = lineage[r.after]
        lineage[q.before] = lane
        rotated = q.before != r.after
        event = outcome(q.method,q.kind,r.status,witness=bit,rotated=rotated)
        rows.append((lane,q.method,q.service,event,q.kind,bit,rotated,r.status))
    rows.reverse()
    kept.close_checked(at,tuple(rows))
    return [row[0] for row in rows]
