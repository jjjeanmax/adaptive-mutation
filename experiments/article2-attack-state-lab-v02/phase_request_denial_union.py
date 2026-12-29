"""Passive uncertainty propagation for a single missing POST completion.

Only the observer receives these hypotheses. There is no authorization output.
Ordinary closures do not know a response length or any erased handler. Compare
against the same receiver interface without length for the missing token.
As in Rejoin, views must be unique, authenticated, final for each source and
carry one clock. The dispatcher supplies *all* earlier receipts, once only.
"""
from phase_request_arrival import Result
from phase_request_epoch_quarantine import Isolated
from phase_request_handler_history import OPEN, UNKNOWN
from phase_request_ingress import ALL
from phase_request_open_rejoin import Rejoin, report


def denial(q, stamp, at, replies, rotations):
    """The opening projection is a possibility, not a recovered route."""
    if type(q.kind) is not int or q.kind != UNKNOWN:
        return None
    candidate = report(q._replace(kind=OPEN), stamp, at, replies, rotations)
    if candidate is None or candidate.granted:
        return None
    return candidate


class _Histories:
    """Fixed memory multiplier. No branch selection by score or future data."""

    def __init__(self, initial, factory):
        self.tracks = initial, Isolated(factory), Isolated(factory)
        self.ambiguous = False
        self.stop_all = False
        self.answers = ()

    def issue(self, event, *, subtype):
        self.answers = tuple(t.issue(event, subtype=subtype) for t in self.tracks)
        combined = 0
        for mask in self.answers:
            if type(mask) is not int or not 1 <= mask <= ALL:
                self.stop_all = True
                return ALL
            combined |= mask
        if (any(t.stop_all for t in self.tracks)
                or (not self.ambiguous and len(set(self.answers)) != 1)):
            self.stop_all = True
            return ALL
        return combined

    def finish(self, token, *, authorizations=None, ordinary=None):
        return all(t.finish(token, authorizations=authorizations, ordinary=ordinary)
                   for t in self.tracks)

    def ambiguous_denial(self, candidate):
        self.ambiguous = True
        opened, erased, denied = self.tracks
        token = candidate.token
        def ordinary(status):
            return Result(token, candidate.before, status, False), None, None
        return (opened.finish(token, authorizations=(candidate,))
                and erased.finish(token, ordinary=ordinary(None))
                and denied.finish(token, ordinary=ordinary(401)))


class DenialUnion(Rejoin):
    """When the closed POST was denied, keep its possible meanings separate.

    The caller reports an unavailable completion by authorizations=() for
    any lost POST of unknown type, including an ordinary POST. This sentinel
    is never evidence that a session was requested.
    """

    def __init__(self, factory):
        super().__init__(factory, allow_missing_kind=True)
        self.shadow = _Histories(self.shadow, factory)
        self.branched = -1

    def _advance(self, at, replies, rotations):
        stamp, q = self.opening
        candidate = denial(q, stamp, at, replies, rotations)
        if candidate is None:
            super()._advance(at, replies, rotations)
            return
        if not self.shadow.ambiguous_denial(candidate):
            self._abort()
            return
        for event, subtype, auth, result in self.backlog:
            self.shadow.issue(event, subtype=subtype)
            if (self.shadow.stop_all or not self.shadow.finish(
                    event[1].token, authorizations=auth, ordinary=result)):
                self._abort()
                return
        self.backlog.clear()
        self.opening = None
        self.branched = self.rejoined = self.pos
