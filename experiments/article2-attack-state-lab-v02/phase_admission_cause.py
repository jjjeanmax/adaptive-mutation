"""Passive two-cause diagnostic for one bounded local numerical job.

One object per job. Only the harness guarantees the two-cause contract:
a rejected BEGIN can only be an engine policy refusal or write contention.
Never interpret an allowed transaction alone as evidence of contention in
an open system. No phase decision grants permission to do anything.
"""
from typing import NamedTuple

from phase_request_arrival import Call, Result
from phase_request_dispatch_evidence import DispatchEvidence
from phase_request_handler_history import OPEN
from phase_request_history import key
from phase_request_source_alternatives import disputed
from phase_request_two_lines import ALL, GAP


class Decision(NamedTuple):
    call: Call
    allowed: bool
    issued: int
    received: int


def _opening(q):
    return (type(q) is Call and key(q.token) and key(q.before)
            and type(q.method) is str and q.method == 'POST'
            and type(q.service) is int and q.service >= 0
            and type(q.kind) is int and q.kind == OPEN)


def reason(batch, q, at, closed, result, witness, checked):
    """Use only the exact callback of a closed BEGIN, never the engine code."""
    if (not _opening(q) or type(batch) is not tuple or len(batch) != 1
            or type(batch[0]) is not Decision):
        return None
    d = batch[0]
    if (not _opening(d.call) or d.call != q or type(d.allowed) is not bool
            or any(type(t) is not int for t in (at, d.issued, d.received, closed))
            or not 0 <= at < d.issued <= d.received < closed <= at + GAP
            or type(result) is not Result or result.token != q.token
            or not key(result.token) or not key(result.after)
            or type(result.status) is not int or result.joined is not False):
        return None
    if disputed(q, result, witness, checked):
        return 'busy' if d.allowed else 'policy'
    if (d.allowed and checked is True and witness is True and result.status == 200
            and result.after != q.before):
        return 'success'
    return None


class AdmissionCause(DispatchEvidence):
    """Keep uncertainty about purpose distinct from evidence of a past cause."""

    def __init__(self, model, rules):
        super().__init__(model, rules)
        self.unknown = False
        self.policy_seen = False

    def forecast(self, at, q, receipts=(), **kwargs):
        """Return the two raw interpretations and the guarded phase mask."""
        pair = super().estimate(at, q, receipts, **kwargs)
        mask = pair.possible | int(self.policy_seen)
        if self.unknown or self.broken or self._end >= at:
            mask = ALL
        return pair, mask

    def close(self, result, witness=None, *, size=None, access_source=False,
              decisions=(), closed=None):
        call = self._pending
        self.cause = None
        if not self.broken and _opening(call):
            if self._end < self._at:
                self.cause = reason(decisions, call, self._at, closed, result,
                                    witness, access_source)
            if self.cause is None:
                self.unknown = True
            elif self.cause in ('busy', 'policy'):
                # In this no-rotation case both branches receive the same
                # resolved observation. Never fabricate a queue notification.
                self._pending = None
                self._end = closed
                self._accepted.pop(call.before, None)
                busy = self.cause == 'busy'
                self.policy_seen |= not busy
                for state in self._states:
                    state.close(result._replace(status=409) if busy else result,
                                None if busy else witness, size=size,
                                access_source=not busy)
                    if state.broken:
                        self.broken = True
                        break
                return
        elif decisions:
            self.unknown = True
        cause = self.cause
        super().close(result, witness, size=size, access_source=access_source, closed=closed)
        self.cause = cause
