"""Direct singleton path for passive observation of a pair of tasks.

The caller supplies SourceChoice.read results. Work is still reconciled via
the independent completion ledger after the entire group has been consumed.
No role, reference phase or completion of a current operation is an input.
"""
from phase_request_early_history import NotifiedHistory
from phase_request_worker_history import Call, Seen, GAP, key, operation
from phase_request_opening_scope import Q1, Q2, Q3, AGE_Q2, Change, _valid
from phase_request_task_intake import UNKNOWN


class DirectHistory(NotifiedHistory):
    """Like NotifiedHistory, without constructing Work for a known singleton."""

    def select(self, at, calls, receipts, verified, *, notice=None):
        if (type(calls) is not tuple or len(calls)!=1 or notice is not None
                or type(verified) is not tuple or len(verified)!=1
                or type(verified[0]) is not int or verified[0] not in (0,1)):
            return super().select(at,calls,receipts,verified,notice=notice)
        if (self.broken or self.pending or type(at) is not int or at<=self.tick
                or type(receipts) is not tuple):
            self._stop()
        for r in receipts:
            if (type(r) is not Seen or not key(r.token) or not key(r.after)
                    or type(r.stamp) is not int or not 0<=r.stamp<at):
                self._stop()
            receipt = self.live.get(r.after)
            if (receipt is not None and r.token==receipt[1] and r.stamp>=receipt[2]
                    and not receipt[3]):
                self.live[r.after] = (*receipt[:3],True)
        q = calls[0]
        if (type(q) is not Call or not key(q.token) or q.token in self.seen
                or not key(q.before) or q.before in self.retired
                or not operation(q.method,q.service,q.kind)):
            self._stop()
        self.seen.add(q.token)
        self.tick, self.pending = at, calls
        entry = self.live.get(q.before)
        if entry is None or not entry[3]:
            return (UNKNOWN,)
        k = verified[0]
        fresh = 0 < at-self.last[k] <= GAP
        if entry[0]!=k:
            if (not fresh or len(self.live)!=2 or not all(r[3] for r in self.live.values())
                    or not 0 < at-self.last[entry[0]] <= GAP):
                return (UNKNOWN,)
        past, span, transfer = self._view(q,k,at)
        return (self._infer(q,past if fresh else (),span,transfer),)


def adjusted(pair, q, at, lane, kept, note):
    """Fused equivalent of widen(base, additions(...), boundary=True).

    Private trusted inputs: model pair, validated Call, tick, Retained state
    and a verified Change (or no change) in the same service namespace.
    """
    if type(lane) is not int or lane not in (0,1) or at<=kept.last:
        return pair
    p = kept.trails[lane]
    if p.last<0 or not 0 < at-p.last <= GAP:
        return pair
    mask, fixed = pair
    if q.method=='POST':
        if (mask==Q2 and p.failures==3 and p.service==q.service and p.start>=0
                and at-p.start>=AGE_Q2):
            return mask|Q3, fixed
        return pair
    if p.opened<0:
        return pair
    if p.distance==0 and p.service==q.service:
        mask |= Q3
    if (type(note) is Change and _valid(note) and note.service==p.service
            and p.opened<note.ended<=note.received<at):
        mask |= Q1
    return mask,fixed


def predict(tracker, kept, at, calls, receipts, verified, notice, change):
    """Only call with the result of local origin verification for each index."""
    pairs = tracker.select(at,calls,receipts,verified,notice=notice)
    if type(verified) is not tuple or len(verified)!=len(calls):
        return (UNKNOWN,)*len(calls)
    if len(calls)==1:
        return (adjusted(pairs[0],calls[0],at,verified[0],kept,change),)
    return tuple(adjusted(p,q,at,k,kept,change)
                 for p,q,k in zip(pairs,calls,verified,strict=True))
