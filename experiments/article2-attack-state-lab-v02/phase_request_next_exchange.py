"""One-call fallback for a missing opening receipt in a passive archive.

A subsequent, successful exchange on an unchanged, non-reused binding
supports only the next call. It does not attest the initial exchange,
task purpose or actor identity. Requires authenticated ordered sources
sharing a clock. Seen and Note are projections of one client row.
"""
from phase_request_continuation import ContinuationHistory
from phase_request_outcome_history import Note
from phase_request_two_lines import GAP
from phase_request_worker_history import Seen, key


def confirmed(slot, entry, at, receipts, notes):
    """Match one exact completed round trip, rejecting ambiguous projections."""
    if (slot.token == entry[1] or slot.before != slot.after
            or not entry[2] < slot.issued < at <= slot.issued + GAP):
        return False
    matches = [r for r in receipts if r.token == slot.token]
    reports = [n for n in notes if type(n) is Note and n.token == slot.token]
    if len(matches) != 1 or len(reports) != 1:
        return False
    r, n = matches[0], reports[0]
    return (type(r) is Seen and key(r.after) and key(n.before) and key(n.after)
            and r.after == n.before == n.after == slot.after and n.ok is True
            and type(n.returned) is int and type(n.received) is int
            and slot.issued <= r.stamp == n.returned <= n.received < at)


class NextExchange(ContinuationHistory):
    """Use continuation() and close() serially, as in ContinuationHistory."""

    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._eligible = {}
        self._active = False
        self.recovered = False

    def _commit(self):
        # Use the actual service status before any recovery by another adapter.
        last = {}
        for (_, _, row), (call, result, _, _) in zip(
                self._closed, self._raw, strict=True):
            lane = row[0]
            valid = (lane not in last and result.status is not None
                     and 200 <= result.status < 300 and call.before == result.after)
            last[lane] = call.token if valid else None
        super()._commit()
        for lane, token in last.items():
            self._eligible[lane] = token, False

    def _open(self, at, q, receipts, notice):
        super()._open(at, q, receipts, notice)
        for entry in self.tracker.live.values():
            lane = entry[0]
            token, ok = self._eligible.get(lane, (None, False))
            if not token or entry[3]:
                self._eligible.pop(lane, None)
                continue
            if (any(r.token == token for r in receipts)
                    or any(type(n) is Note and n.token == token for n in self._batch)):
                slot = self._slots[lane][-1]
                # A second presentation, including a late correction, cannot
                # turn ambiguous evidence into a fresh permission.
                if (ok or token != slot.token
                        or not confirmed(slot, entry, at, receipts, self._batch)):
                    self._eligible.pop(lane, None)
                else:
                    self._eligible[lane] = token, True

    def _predict(self, q, at, change, proof):
        t = self.tracker
        entry = t.live.get(q.before)
        if entry is not None:
            lane = entry[0]
            _, ok = self._eligible.pop(lane, (None, False))
            if (self._active and ok and not entry[3] and 0 < at - t.last[lane] <= GAP
                    and not any(row[0] == lane for _, _, row in self._closed)):
                # Scoped view only. Restore the original gate before close(),
                # including on error. Never insert an opening receipt.
                self._restore = q.before, entry
                t.live[q.before] = (*entry[:3], True)
                self.recovered = True
        return super()._predict(q, at, change, proof)

    def continuation(self, at, q, receipts=(), *, notes=(), notice=None,
                     change=None, proof=None):
        self._active = True
        self._restore = None
        self.recovered = False
        try:
            return super().continuation(at, q, receipts, notes=notes, notice=notice,
                                        change=change, proof=proof)
        finally:
            self._active = False
            if self._restore is not None:
                name, entry = self._restore
                self.tracker.live[name] = entry
                self._restore = None
