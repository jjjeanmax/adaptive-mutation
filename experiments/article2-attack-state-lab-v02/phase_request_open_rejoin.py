"""Passive two-source history rejoin after at most one lost opening.

The receipt is an authenticated observation of a particular service reply
in this experiment. A rotation is a local service ledger entry. Neither is
a grant; the synthetic record below is internal to the observation model.
Require unique, non-reissued keys and complete per-token snapshots at issue.
These functions do not authorize actions or alter earlier answers.
"""
from typing import NamedTuple
from phase_request_arrival import Call
from phase_request_epoch_quarantine import Isolated
from phase_request_handler_history import OPEN, UNKNOWN
from phase_request_history import key
from phase_request_ingress import Grant


class Receipt(NamedTuple):
    token: str
    before: str
    after: str
    status: int
    received: int


class Rotation(NamedTuple):
    token: str
    before: str
    after: str
    service: int
    received: int


def report(q, opening_at, at, replies, rotations, *, allow_missing_kind=False):
    """Match only the available snapshot for a single pending operation."""
    if (type(q) is not Call or not key(q.token) or not key(q.before)
            or type(q.service) is not int or q.service<0 or type(q.kind) is not int
            or q.method!='POST' or q.kind not in (OPEN,UNKNOWN)
            or type(allow_missing_kind) is not bool
            or type(opening_at) is not int or type(at) is not int or not 0<=opening_at<at
            or type(replies) is not tuple or len(replies)!=1 or type(rotations) is not tuple):
        return None
    r = replies[0]
    if (type(r) is not Receipt or type(r.received) is not int
            or not opening_at<=r.received<at or type(r.status) is not int
            or not key(r.token) or not key(r.before) or not key(r.after)
            or r.token!=q.token or r.before!=q.before):
        return None
    if r.status==401:
        if q.kind!=OPEN or rotations or q.before!=r.after:
            return None
        return Grant(q.token,q.before,q.service,q.before,False)
    if (r.status!=200 or r.before==r.after or len(rotations)!=1
            or (q.kind==UNKNOWN and not allow_missing_kind)):
        return None
    rot = rotations[0]
    if (type(rot) is not Rotation or type(rot.received) is not int
            or not 0<=rot.received<at or type(rot.service) is not int
            or not key(rot.token) or not key(rot.before) or not key(rot.after)
            or rot[:4]!=(q.token,q.before,r.after,q.service)):
        return None
    return Grant(q.token,q.before,q.service,r.after,True)


class Rejoin:
    """Fallback continues live. A second observer pauses at the missing close."""
    def __init__(self, factory, *, allow_missing_kind=False):
        if type(allow_missing_kind) is not bool:
            raise TypeError('explicit policy required')
        self.fallback = Isolated(factory)
        self.shadow = Isolated(factory)
        self.extended = allow_missing_kind
        self.opening = None
        self.rejoined = -1
        self.pos = -1
        self.backlog = []
        self.pending = None
        self.stopped = False

    def _abort(self):
        self.shadow = None
        self.backlog.clear()
        self.opening = None

    def _advance(self, at, replies, rotations):
        stamp,q = self.opening
        record = report(q,stamp,at,replies,rotations,allow_missing_kind=self.extended)
        if record is None:
            if len(self.backlog)>=3 or (replies and rotations) or len(replies)>1 or len(rotations)>1:
                self._abort()
            return
        if not self.shadow.finish(q.token,authorizations=(record,)):
            self._abort()
            return
        for event,subtype,authorizations,ordinary in self.backlog:
            self.shadow.issue(event,subtype=subtype)
            if not self.shadow.finish(event[1].token,authorizations=authorizations,ordinary=ordinary):
                self._abort()
                return
        self.backlog.clear()
        self.opening = None
        self.rejoined = self.pos

    def issue(self,event,*,subtype=None,replies=(),rotations=()):
        if self.stopped or self.pending is not None:
            self.stopped = True
            raise ValueError('bad order')
        self.pos += 1
        self.pending = event,subtype
        current = self.fallback.issue(event,subtype=subtype)
        if self.fallback.stop_all:
            self._abort()
        if self.opening is not None:
            if type(replies) is not tuple or type(rotations) is not tuple:
                self._abort()
            else:
                self._advance(event[0],replies,rotations)
        if self.shadow is not None and self.opening is None:
            other = self.shadow.issue(event,subtype=subtype)
            if self.shadow.stop_all:
                self._abort()
            elif self.rejoined>=0:
                return other
            elif current!=other:
                self._abort()
        return current

    def finish(self,token,*,authorizations=None,ordinary=None):
        if self.stopped or self.pending is None:
            self.stopped = True
            raise ValueError('missing operation')
        event,subtype = self.pending
        self.pending = None
        self.fallback.finish(token,authorizations=authorizations,ordinary=ordinary)
        if self.fallback.stop_all:
            self._abort()
        if self.shadow is None:
            return
        if authorizations==() and ordinary is None:
            if self.opening is not None or self.rejoined>=0:
                self._abort()
            else:
                self.opening = event[0],event[1]
        elif self.opening is not None:
            self.backlog.append((event,subtype,authorizations,ordinary))
        elif not self.shadow.finish(token,authorizations=authorizations,ordinary=ordinary):
            self._abort()
