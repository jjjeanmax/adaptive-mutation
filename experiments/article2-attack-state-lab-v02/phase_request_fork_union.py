"""Online, passive fork-on-loss version of the single-gap set observer.

Requires immutable records and deterministic lanes with an independent fork().
Only a missing completion causes a snapshot. Preserve the still pending call
in each copy, including all same-time rows, token ledgers and queued notices.
No reconstruction of model state from a truncated history. A second missing
completion invalidates this experimental observer until the next epoch.
"""
from phase_request_denial_union import DenialUnion, _Histories, denial
from phase_request_epoch_quarantine import Isolated
from phase_request_ingress import ALL


def fork_open(source):
    """Clone a healthy demultiplexer. Bind each reference to its copied lane."""
    if (type(source) is not Isolated or source.pending is None or
            source.stop_all or source.unbound is not None or source.failed or
            source.quarantine or source.unknown or source.missing):
        raise ValueError("ineligible checkpoint")
    lanes = {lane: lane.fork() for lane in source.mail}
    if (len(set(lanes.values())) != len(lanes) or
            any(t in source.mail or t.disabled for t in lanes.values())):
        raise ValueError("non-independent copy")
    copy = Isolated(source.factory)
    copy.active = {k:lanes[v] for k, v in source.active.items()}
    copy.owner = {k:lanes[v] for k, v in source.owner.items()}
    copy.mail = {lanes[k]:v.copy() for k, v in source.mail.items()}
    copy.notices = {lanes[k]:v for k, v in source.notices.items()}
    lane, q = source.pending
    copy.pending = lanes[lane], q
    copy.last = source.last
    copy.incoming, copy.taken = source.incoming, source.taken
    copy.closed = source.closed.copy()
    copy.used = source.used.copy()
    copy.retired = source.retired.copy()
    copy.claimed = source.claimed.copy()
    copy.acknowledged = source.acknowledged.copy()
    copy.skipped, copy.discarded = source.skipped, source.discarded
    return copy


def _expand(source):
    pair = fork_open(source), fork_open(source)
    if set(pair[0].mail).intersection(pair[1].mail):
        raise ValueError("shared copies")
    group = _Histories.__new__(_Histories)
    group.tracks = (source, *pair)
    group.ambiguous = group.stop_all = False
    group.answers = ()
    return group


class ForkUnion(DenialUnion):
    """Switch to the recovered history only after checking its full backlog."""

    def __init__(self, factory):
        self.current = Isolated(factory)
        self.shadow = None
        self.opening = self.pending = None
        self.extended = True
        self.rejoined = self.pos = self.branched = -1
        self.backlog = []
        self.invalid = self.stopped = False
        self.missing = self.rejected = 0

    def _invalidate(self):
        self._abort()
        self.invalid = True
        return ALL

    def _recover(self, at, replies, rotations):
        if type(replies) is not tuple or type(rotations) is not tuple:
            self._abort()
            return
        stamp, q = self.opening
        if denial(q, stamp, at, replies, rotations) is not None:
            try:
                self.shadow = _expand(self.shadow)
            except (AttributeError, TypeError, KeyError, ValueError, OverflowError):
                self.rejected += 1
                self._abort()
                return
        self._advance(at, replies, rotations)
        if self.rejoined >= 0:
            self.current = self.shadow

    def issue(self, event, *, subtype=None, replies=(), rotations=()):
        if self.stopped or self.pending is not None:
            self.stopped = True
            raise ValueError("bad order")
        self.pending = event, subtype
        self.pos += 1
        if self.invalid:
            return ALL
        if self.opening is not None:
            if type(event) is not tuple or len(event) != 6:
                return self._invalidate()
            self._recover(event[0], replies, rotations)
        answer = self.current.issue(event, subtype=subtype)
        if self.current.stop_all or type(answer) is not int or not 1 <= answer <= ALL:
            return self._invalidate()
        return answer

    def finish(self, token, *, authorizations=None, ordinary=None):
        if self.stopped or self.pending is None:
            self.stopped = True
            raise ValueError("missing operation")
        event, subtype = self.pending
        self.pending = None
        if self.invalid:
            return
        if type(authorizations) is tuple and not authorizations and ordinary is None:
            self.missing += 1
            if self.missing != 1:
                self._invalidate()
                return
            try:
                self.shadow = fork_open(self.current)
                self.opening = event[0], event[1]
            except (AttributeError, TypeError, KeyError, ValueError, OverflowError):
                self.rejected += 1
                self._abort()
        elif self.opening is not None:
            self.backlog.append((event, subtype, authorizations, ordinary))
        ok = self.current.finish(token, authorizations=authorizations, ordinary=ordinary)
        if self.current.stop_all or (not ok and self.rejoined >= 0):
            self._invalidate()
