"""Passive per-call decisions in the job executing a numeric request.

A serialized owner supplies a current invocation, not merely a task ID.
A trusted adapter delivers ordered observations to FixedSession. Source time
and local elapsed time have the same unit (ns) but distinct origins. A replay
does not reconstruct when the original worker received a decision.
"""
from phase_request_fixed_session import FixedSession, EMPTY, GAP, natural, name
from phase_request_task_intake import UNKNOWN


class EntryObserver:
    """One local worker loop with two immutable execution frames.

    begin, revoke, take, use and finish must be serialized on this loop.
    On a broken order the owner must register a fresh pair of jobs. A missing
    release never opens a new group. A lost cancellation is not observable.
    """
    def __init__(self, seats, model, operands, opened):
        self.state = FixedSession(seats, model, operands, opened)
        self._active = {}
        self._revoked = set()
        self._start = None
        self._last = -1

    def _time(self, stamp):
        if not natural(stamp) or stamp < self._last:
            self.state.stop()
            self._active.clear()
            return False
        self._last = stamp
        return True

    def begin(self, events, samples, start):
        """start is the local time of intake. No historical close is consulted."""
        self._active.clear()
        if self._start is not None or not self._time(start):
            self.state.stop()
        self._start = start
        proposed = self.state.issue(events, samples)
        if not self.state.failed:
            cut, calls, _ = self.state.pending
            if self._revoked:
                proposed = tuple(EMPTY if q.token in self._revoked else value
                                 for q,value in zip(calls,proposed,strict=True))
                for q in calls:
                    if q.token in self._revoked:
                        self.state.active.pop(q.token,None)
            for q, reply in zip(calls, proposed, strict=True):
                if reply.index >= 0:
                    frame = self.state.frames[reply.index]
                    self._active[q.token] = (frame, min(GAP, reply.until-cut),
                                              (reply.main,reply.fixed))
        return proposed

    def revoke(self, token):
        """Owner indication of cancellation, even when final accounting is late."""
        if not name(token):
            self._active.clear()
            self.state.stop()
            return
        self._revoked.add(token)
        self.state.active.pop(token,None)
        self._active.pop(token, None)

    def take(self, token, frame, operand, now):
        """Consume once at the real point of use; no waiting, no default q0."""
        if not self._time(now) or self.state.failed or not name(token):
            return UNKNOWN
        item = self._active.pop(token, None)
        self.state.active.pop(token,None)
        if item is None:
            return UNKNOWN
        expected, lifetime, pair = item
        if (self.state.pending is None or frame is not expected or
                not self.state.registry.current(frame) or frame.operand is not operand or
                not 0 < now-self._start < lifetime):
            return UNKNOWN
        return pair

    def finish(self, close, now):
        self._active.clear()
        if not self._time(now) or self._start is None:
            self.state.stop()
            return False
        self._start = None
        return self.state.close(close)
