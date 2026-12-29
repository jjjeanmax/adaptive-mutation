"""Passive prefix evidence for q0/q1/q3. No action authorization.

Inputs follow SingleExtension: at most two serial lines, unique tokens, authenticated
receipts and key lifetimes. Report known discontinuities with changed=True.
There is no inference of a benign purpose from a missing opening.
"""
from typing import NamedTuple

from phase_request_single_extension import SingleExtension, SURVEY, GAP, Result
from phase_request_history import key
from phase_request_handler_history import CATALOG, OPEN, FORWARD, READ_REMOTE


class Predictions(NamedTuple):
    base: int
    once: int
    widen: int
    force: int
    opened: int
    restricted: int
    combined: int


class Link(NamedTuple):
    token: str
    time: int
    service: int
    opened: bool
    transfer: bool
    catalog: bool
    seen: bool = False


class PrefixEvidence:
    def __init__(self):
        self.once = SingleExtension()
        self.pending = None
        self.last = {}
        self.stopped = False

    def _stop(self):
        self.stopped = True
        self.pending = None
        self.last.clear()

    def issue(self, mask, at, q, receipts=(), *, changed=False):
        if self.stopped:
            if type(mask) is not int or not 1 <= mask <= 63:
                raise ValueError('invalid phase set')
            return Predictions(*([mask] * 7))
        tied = False
        if at == self.once.now and hasattr(q, 'before') and type(q.before) is str:
            tied = q.before in self.once.touched
        original = self.once.issue(mask, at, q, receipts, changed=changed)
        fallback = Predictions(*([mask] * 7))
        if self.once.stopped:
            self._stop()
            return fallback
        if changed:
            self.last.clear()
        for ack in receipts:
            for lane, item in self.last.items():
                if ack.token == item.token:
                    if lane != ack.after or ack.stamp < item.time or item.seen:
                        self._stop()
                        return fallback
                    self.last[lane] = item._replace(seen=True)
        old = self.last.pop(q.before, None)
        if (tied or not old or not old.seen or old.service != q.service or
                old.token == q.token or not 0 < at - old.time <= GAP):
            old = None
        read = q.kind == CATALOG and q.method == 'GET' and not tied
        self.pending = q, at, tied, read, old
        active = old is not None and old.opened
        ambiguous = mask == 2 and read and old is not None and old.catalog and not active
        wide = mask | 1 | SURVEY if ambiguous else mask
        opened = original.once if active else mask
        restricted = opened if active and not old.transfer else mask
        return Predictions(mask, original.once, wide, 1 if ambiguous else mask,
                           opened, restricted, wide if ambiguous else restricted)

    def close(self, result, witness=None, *, verified=False):
        if self.stopped:
            return
        self.once.close(result)
        if (self.once.stopped or self.pending is None or type(result) is not Result
                or type(verified) is not bool or type(result.joined) is not bool
                or (witness is not None and type(witness) is not bool)):
            self._stop()
            return
        q, at, tied, read, old = self.pending
        self.pending = None
        lane = result.after
        if not key(lane) or lane in self.last or len(self.last) >= 2:
            self._stop()
            return
        if tied or type(result.status) is not int or result.status != 200:
            return
        if q.kind == OPEN:
            if (q.method == 'POST' and verified and witness is True and not result.joined
                    and q.before != lane and lane not in self.once.touched):
                self.last[lane] = Link(q.token, at, q.service, True, False, False)
            return
        if lane != q.before or verified or witness is not None:
            return
        transfer = ((q.kind == FORWARD and q.method == 'POST')
                    or (q.kind == READ_REMOTE and q.method == 'GET' and result.joined))
        if (not read or result.joined) and not transfer:
            return
        self.last[lane] = Link(q.token, at, q.service, old is not None and old.opened,
                               transfer or (old is not None and old.transfer), read)
