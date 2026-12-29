"""Passive experiment 301. Never grants access or establishes the purpose of a call.

Requires the same two-line, serial, authenticated input contract as KindCheck,
with unique tokens. The adapter verifies results and exact secondary joins.
A response receipt is used only at a later tick. H and J are the two FORWARD
subtypes; their adjacency does not establish identity of a delegated grant.
"""
from typing import NamedTuple

from phase_request_arrival import Call, Result, Seen
from phase_request_history import key
from phase_request_sequence_support import symbol
from phase_request_two_lines import GAP


class Route(NamedTuple):
    previous: int
    widened: int
    routed: int
    split: int
    evidence: int


class _Link(NamedTuple):
    at: int
    service: int
    token: str
    retry: bool = False
    opened: bool = False
    handed: bool = False
    routed: bool = False
    read: bool = False
    seen: bool = False


ACCESS, RETRY, BOTH, REPEAT = 1, 2, 4, 8


def compare(mask, flags, op):
    via = bool(flags & BOTH) and op in ('C','H','J','R')
    wide = mask | 1 if via else mask
    routed = 1 if via else mask
    survey = (not via and op=='C' and mask & 8 and
              flags & (RETRY | REPEAT) == RETRY | REPEAT)
    return Route(mask,wide,routed,8 if survey else routed,flags)


class AccessRoute:
    """Previous is the supplied 299 estimator output. Last two arms are controls."""

    def __init__(self):
        self.stopped = False
        self.last = {}
        self.touched = set()
        self.pending = None
        self.now = -1

    def _stop(self):
        self.stopped = True
        self.last.clear()
        self.pending = None

    def issue(self, mask, at, q, receipts=(), *, changed=False, subtype=None):
        if type(mask) is not int or not 1<=mask<=63:
            raise ValueError('invalid phase mask')
        original = Route(mask,mask,mask,mask,0)
        if self.stopped:
            return original
        if (self.pending is not None or type(at) is not int or at<self.now or at<0
                or type(changed) is not bool or type(q) is not Call
                or not key(q.before) or not key(q.token)
                or type(q.service) is not int or q.service<0
                or type(q.kind) is not int or not 0<=q.kind<=6
                or q.method not in ('GET','POST') or type(receipts) is not tuple
                or (at==self.now and (changed or receipts))):
            self._stop()
            return original
        if at!=self.now:
            self.touched.clear()
        self.now = at
        if changed:
            self.last.clear()
        for ack in receipts:
            if (type(ack) is not Seen or not key(ack.after) or not key(ack.token)
                    or type(ack.stamp) is not int or not 0<=ack.stamp<at):
                self._stop()
                return original
            for name, row in self.last.items():
                if row.token!=ack.token:
                    continue
                if row.seen or name!=ack.after or ack.stamp<row.at:
                    self._stop()
                    return original
                self.last[name] = row._replace(seen=True)
        old = self.last.pop(q.before,None)
        tied = q.before in self.touched
        self.touched.add(q.before)
        op = symbol(q.kind,subtype)
        if (op=='?' or (op in 'OHJ')!=(q.method=='POST')):
            op = '?'
        if (tied or not old or not old.seen or q.service!=old.service
                or not 0<at-old.at<=GAP):
            old = None
        self.pending = q,op,old,tied
        flags = 0
        if old and old.opened:
            flags = ACCESS | RETRY*old.retry | BOTH*old.routed | REPEAT*old.read
        return compare(mask,flags,op)

    def close(self, result, witness=None, *, verified=False):
        if self.stopped:
            return
        if self.pending is None:
            self._stop()
            return
        q,op,old,tied = self.pending
        self.pending = None
        if (type(result) is not Result or not key(result.after) or result.token!=q.token
                or type(result.joined) is not bool or type(verified) is not bool
                or (witness is not None and type(witness) is not bool)):
            self._stop()
            return
        target = result.after
        rotated = q.before!=target
        if rotated:
            if target in self.last or target in self.touched:
                self._stop()
                return
            self.touched.add(target)
        if tied or type(result.status) is not int:
            return
        base = _Link(self.now,q.service,q.token)
        if op=='O' and verified and not result.joined:
            if rotated and witness is True and result.status==200:
                state = base._replace(opened=True,retry=bool(old and old.retry and not old.opened))
            elif not rotated and witness is False and result.status==401:
                state = base._replace(retry=True)
            else:
                return
        elif (old and old.opened and not rotated and not verified and witness is None
              and op in ('D','C','H','J','R') and result.status==200
              and result.joined==(op in ('J','R'))):
            state = base._replace(opened=True,retry=old.retry,
                handed=op=='H',routed=old.routed or (old.handed and op=='J'),
                read=op=='C')
        else:
            return
        if len(self.last)>=2:
            self._stop()
            return
        self.last[target] = state
