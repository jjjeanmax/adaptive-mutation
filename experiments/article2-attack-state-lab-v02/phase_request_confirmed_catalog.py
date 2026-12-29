"""Passive diagnostic for two serial, non-reassigned task keys (study 298C).

Use one observer per trusted session, with authenticated, unique request IDs,
ordered input and one clock. Receipts for earlier timestamps must be delivered
before the first call of each tick. The two sources of information are the
service and a client receipt. A Note copied from that receipt is not a third
source. A prior successful read is never evidence of benign intent.
"""
from typing import NamedTuple
from phase_request_handler_history import CATALOG, OPEN
from phase_request_worker_history import Call, Result, Seen
from phase_request_two_lines import GAP

EXTERNAL, ROUTINE, SURVEY = 2, 1, 8


class _Last(NamedTuple):
    at: int
    service: int
    token: str
    opened: bool
    reads: int
    acknowledged: bool = False


class Views(NamedTuple):
    base: int
    opened: int
    partial: int
    forced_control: int


def compare(mask, linked, repeated):
    # The last column is an experimental control, never a permission.
    if mask != EXTERNAL or not repeated:
        return Views(mask,mask,mask,mask)
    additional = mask | ROUTINE | SURVEY
    return Views(mask, additional if linked else mask, additional,
                 ROUTINE if linked else mask)


class ConfirmedCatalog:
    """issue first, then close with the result which the caller now observes."""

    def __init__(self):
        self.last = {}
        self.time = -1
        self.pending = None
        self.touched = set()
        self.stopped = False

    def _stop(self):
        self.stopped = True
        self.last.clear()
        self.pending = None

    def issue(self, mask, at, call, receipts=(), *, changed=False):
        if type(mask) is not int or not 1<=mask<=63:
            raise ValueError('invalid phase set')
        same = Views(mask,mask,mask,mask)
        if self.stopped:
            return same
        if (self.pending is not None or type(at) is not int or at<0 or at<self.time
                or type(call) is not Call or not call.before or not call.token
                or type(call.service) is not int or call.service<0
                or type(call.kind) is not int or type(changed) is not bool
                or (at==self.time and (receipts or changed))):
            self._stop()
            return same
        if at>self.time:
            self.touched.clear()
        self.time = at
        if changed:
            self.last.clear()
        for event in receipts:
            if type(event) is not Seen or type(event.stamp) is not int or not 0<=event.stamp<at:
                self._stop()
                return same
            row = self.last.get(event.after)
            if row is not None and row.token==event.token:
                if row.acknowledged or event.stamp<row.at:
                    self._stop()
                    return same
                self.last[event.after] = row._replace(acknowledged=True)
            elif any(r.token==event.token for r in self.last.values()):
                self._stop()
                return same
        key = call.before
        overlap = key in self.touched
        self.touched.add(key)
        prev = self.last.pop(key,None)
        read = call.method=='GET' and call.kind==CATALOG
        if (not read or not prev or not prev.acknowledged or prev.service!=call.service
                or overlap or prev.at>=at or (prev.reads and at-prev.at>GAP)):
            prev = None
        self.pending = call,prev,overlap
        if prev is None:
            return same
        return compare(mask,prev.opened,prev.reads>=2)

    def close(self, result, witness=None, *, verified=False):
        if self.stopped:
            return
        if self.pending is None:
            self._stop()
            return
        q,prev,overlap = self.pending
        self.pending = None
        if (type(result) is not Result or result.token!=q.token or not result.after
                or type(verified) is not bool or (q.before!=result.after and
                (result.after in self.last or result.after in self.touched))):
            self._stop()
            return
        self.touched.add(result.after)
        if overlap or result.joined is not False or type(result.status) is not int or result.status!=200:
            return
        if (q.kind==OPEN and q.method=='POST' and result.after!=q.before
                and witness is True and verified):
            row = _Last(self.time,q.service,q.token,True,0)
        elif (q.kind==CATALOG and q.method=='GET' and result.after==q.before
              and witness is None and not verified):
            row = _Last(self.time,q.service,q.token,bool(prev and prev.opened),
                        min(2,prev.reads+1) if prev else 1)
        else:
            return
        if len(self.last)>=2:
            self._stop()
        else:
            self.last[result.after] = row
