"""Join two passive historical observations before the first call on a new key.

The caller supplies one authenticated, ordered, append-only stream per namespace.
A discontinuity invalidates all prior evidence. A key is used only once per epoch.
The returned event says nothing about whether a session is benign.
"""
from typing import NamedTuple


class Authorization(NamedTuple):
    token: str
    before: str
    after: str
    site: str
    stamp: int
    ok: bool


class Receipt(NamedTuple):
    token: str
    before: str
    after: str
    stamp: int
    received: int
    ok: bool


def _word(v):
    return type(v) is str and v != '' and not v.isspace()


def _time(v):
    return type(v) is int and v >= 0


class OpeningLedger:
    """Only records with an earlier receipt can support the present query."""

    def __init__(self):
        self.auth = {}
        self.claims = {}
        self.receipts = {}
        self.used = set()
        self.now = -1

    def _advance(self, at):
        if not _time(at) or at < self.now:
            raise ValueError('invalid or out-of-order time')
        self.now = at

    @staticmethod
    def _add(store, key, value):
        # Even two identical events are ambiguous without a delivery guarantee.
        store[key] = None if key in store else value

    def register(self, event):
        if (type(event) not in (Receipt, Authorization) or not _time(event.stamp)
                or type(event.ok) is not bool
                or not all(_word(v) for v in event[:3])):
            raise ValueError('invalid event')
        if type(event) is Authorization:
            if not _word(event.site):
                raise ValueError('invalid namespace')
            self._advance(event.stamp)
            self._add(self.auth, event.token, event)
            if event.ok and event.before != event.after:
                self._add(self.claims, event.after, event.token)
        else:
            if not _time(event.received) or event.received < event.stamp:
                raise ValueError('receipt precedes its source')
            self._advance(event.received)
            self._add(self.receipts, event.token, event)

    def discontinuity(self, at):
        self._advance(at)
        self.auth.clear()
        self.receipts.clear()
        self.claims.clear()

    def first(self, at, site, lane):
        """One irreversible attempt at first use, including on a failed join."""
        if not _word(site) or not _word(lane):
            raise ValueError('invalid key')
        self._advance(at)
        if lane in self.used:
            return None
        self.used.add(lane)
        token = self.claims.get(lane)
        a = self.auth.get(token)
        r = self.receipts.get(token)
        if (a is None or r is None or a.site != site or not a.ok or not r.ok or
                a[:3] != r[:3] or not a.stamp <= r.stamp <= r.received < at):
            return None
        return a, r
