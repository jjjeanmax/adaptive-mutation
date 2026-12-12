"""Causal identification of one three-page job from its observable queue trajectory."""
from collections import deque


CODES = ('A', 'B')
MAX_AGE_NS = 18_000_000
TARGET_DEPTH = 3


def natural(value):
    return type(value) is int and value >= 0


def inventory(items):
    """Validate a full SID-scoped list of (resource, opaque identity, current depth)."""
    if not isinstance(items, (list, tuple)):
        return None
    result = {}
    for row in items:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            return None
        code, token, depth = row
        if (code not in CODES or type(token) is not str or not token or token in result
                or not natural(depth) or depth == 0):
            return None
        result[token] = (code, depth)
    return result


class Session:
    """One timer owner, one enrolled SID/epoch, timestamps in one monotonic domain."""

    def __init__(self, sid, epoch):
        if any(type(v) is not str or not v for v in (sid, epoch)):
            raise ValueError('expected nonempty SID and epoch strings')
        self.sid = sid
        self.epoch = epoch
        self.pending = deque()
        self.last_ingress = -1
        self.last_tick = -1
        self.last_source = None
        self.source_watermark = -1
        self.revision_watermark = -1
        self.quarantined_revision = -1
        self.revision = None
        self.previous = {}
        self.identity_state = {}
        self.gap = 'no_observation'

    def receive(self, sid, epoch, seq, source_ns, ingress_ns, items, *, complete=True):
        if (sid, epoch) != (self.sid, self.epoch):
            return 'foreign_binding'
        if not natural(ingress_ns) or ingress_ns < max(self.last_tick, self.last_ingress):
            return 'late_or_invalid_ingress'
        self.last_ingress = ingress_ns
        reason = None
        snapshot = None
        if not natural(seq) or not natural(source_ns) or source_ns > ingress_ns or type(complete) is not bool:
            reason = 'malformed_snapshot'
        elif not complete:
            reason = 'incomplete_snapshot'
        else:
            snapshot = inventory(items)
            if snapshot is None:
                reason = 'malformed_snapshot'
        self.pending.append((ingress_ns, source_ns, seq, snapshot, reason))
        return reason or 'queued'

    def _clear(self, reason):
        self.last_source = None
        self.revision = None
        self.previous = {}
        self.identity_state = {}
        self.gap = reason

    def _apply(self, ingress, source, rev, current, fault):
        if fault is not None:
            self._clear(fault)
            return
        if source < self.source_watermark or rev < self.revision_watermark or rev <= self.quarantined_revision:
            return  # A delayed older notification must not replace a newer snapshot.
        self.source_watermark, self.revision_watermark = source, rev
        if ingress - source > MAX_AGE_NS:
            self._clear('stale_snapshot')
            return
        if self.last_source is not None:
            if ingress - self.last_source > MAX_AGE_NS:
                self._clear('stale_snapshot')
            elif rev > self.revision + 1:
                self._clear('revision_gap')
            elif rev == self.revision and current != self.previous:
                self.quarantined_revision = rev
                self._clear('conflicting_revision')
                return

        # A request admits all its pages atomically. An observed rise in its remaining
        # depth or a change of resource breaks that source contract.
        for token in current.keys() & self.previous.keys():
            prev_code, prev_depth = self.previous[token]
            code, depth = current[token]
            if code != prev_code or depth > prev_depth:
                self.quarantined_revision = rev
                self._clear('inconsistent_identity')
                return
        states = {}
        for token, (_, depth) in current.items():
            if token in self.identity_state:
                states[token] = self.identity_state[token]
            elif self.revision is None and depth <= TARGET_DEPTH:
                states[token] = self.gap + '_unresolved'
            else:
                states[token] = 'three' if depth == TARGET_DEPTH else 'other'
        self.previous, self.identity_state = current, states
        self.revision, self.last_source, self.gap = rev, source, None

    def decide(self, tick_ns):
        if not natural(tick_ns) or tick_ns <= self.last_tick:
            raise ValueError('scheduled ticks must be strictly increasing')
        self.last_tick = tick_ns
        while self.pending and self.pending[0][0] < tick_ns:
            self._apply(*self.pending.popleft())
        if self.last_source is not None and tick_ns - self.last_source > MAX_AGE_NS:
            self._clear('stale_snapshot')
        point = dict.fromkeys(CODES, 0)
        basis = dict.fromkeys(CODES, self.gap or 'observed_other_or_empty')
        for token, (code, _) in self.previous.items():
            state = self.identity_state[token]
            if state == 'three':
                point[code], basis[code] = 1, 'observed_three'
            elif state != 'other' and not point[code]:
                basis[code] = state
        return {'point':point, 'basis':basis}
