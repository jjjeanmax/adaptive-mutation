"""Passive experiment: delay two observers until a denied POST is ambiguous.

One shadow follows the quarantining observer up to the loss. Two other
shadows get exactly that prefix, including the issued but unclosed POST,
only if the earlier response supports multiple histories. No action, clock
sampling, or release of historical answers takes place during replay.

Requires independent, deterministic, side-effect-free lane factories and
the immutable, bounded wire records used by Rejoin. Every receipt can occur
only once. The limit covers additional prefix retention, not the existing
per-epoch key ledgers or Rejoin's separate three-call waiting buffer.
"""
from phase_request_denial_union import DenialUnion, _Histories, denial
from phase_request_handler_history import UNKNOWN
from phase_request_ingress import ALL
from phase_request_open_rejoin import Rejoin


MAX_PREFIX = 1024


class DeferredUnion(DenialUnion):
    """Same issue/finish contract as DenialUnion, with a bounded replay log.

    A prefix limit of zero permits the lost POST itself but no closed
    predecessor. Overflow disables ambiguous recovery only. Never trim
    the front of a prefix and pass the retained suffix off as complete.
    """

    def __init__(self, factory, *, prefix_limit=MAX_PREFIX):
        if type(prefix_limit) is not int or not 0 <= prefix_limit <= MAX_PREFIX:
            raise ValueError('invalid prefix limit')
        # Bypass the eager construction of two additional histories.
        Rejoin.__init__(self, factory, allow_missing_kind=True)
        self.branched = -1
        self.prefix_limit = prefix_limit
        self.overflow = False
        self.replay_failed = False
        self._factory = factory
        self._prefix = []
        self._gap = None
        self._mask = None

    def _release(self):
        self._prefix = None
        self._gap = None

    def _abort(self):
        self._release()
        super()._abort()

    def issue(self, event, *, subtype=None, replies=(), rotations=()):
        mask = super().issue(event, subtype=subtype, replies=replies, rotations=rotations)
        self._mask = mask
        return mask

    def finish(self, token, *, authorizations=None, ordinary=None):
        pending = self.pending
        waiting = self.opening is not None
        super().finish(token, authorizations=authorizations, ordinary=ordinary)
        if self._prefix is None or waiting:
            # Waiting-period closes already belong to Rejoin.backlog.
            return
        event, subtype = pending
        if self.opening is not None:
            if event[1].kind == UNKNOWN:
                self._gap = event, subtype, self._mask
            else:
                self._release()
        elif len(self._prefix) >= self.prefix_limit:
            self.overflow = True
            self._release()
        else:
            self._prefix.append((event, subtype, self._mask, authorizations, ordinary))

    @staticmethod
    def _same(track, event, subtype, expected):
        value = track.issue(event, subtype=subtype)
        return (not track.stop_all and type(value) is int and
                1 <= value <= ALL and value == expected)

    def _expand(self):
        if self._gap is None:
            return False
        histories = _Histories(self.shadow, self._factory)
        for track in histories.tracks[1:]:
            for event, subtype, mask, auth, result in self._prefix:
                if not self._same(track, event, subtype, mask):
                    return False
                if not track.finish(event[1].token, authorizations=auth, ordinary=result):
                    return False
            if not self._same(track, *self._gap):
                return False
        self.shadow = histories
        return True

    def _advance(self, at, replies, rotations):
        stamp, call = self.opening
        if denial(call, stamp, at, replies, rotations) is not None:
            if not self._expand():
                self.replay_failed = True
                self._abort()
                return
        # The original close, backlog processing, and union semantics are
        # shared with the eager model. The current issue is still pending.
        super()._advance(at, replies, rotations)
        if self.opening is None:
            self._release()
