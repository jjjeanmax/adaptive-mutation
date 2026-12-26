"""Passive projection prepared from a closed group, scoped to one task version.

No owner labels, predicted next request, wall time or current status. Use
begin, issue, close in that order. The validated PhaseStream owns all state
transitions. Only the single visible request has a read-only projection.
It cannot ask a question. Shared groups and missing objects use PhaseStream
directly. The model tables must stay immutable throughout the stream.
"""
from collections import Counter
from functools import lru_cache
from typing import NamedTuple

from phase_request_frontier import decide
from phase_request_prefix import Prefix, support
from phase_request_service_history import Context
from phase_request_service_agreement import robust
from phase_request_streaming import (
    PhaseStream, Intake, Hint, Choice, Estimate, ALL, LIMIT, Evidence,
    agreement, identity, status, view,
)


class _History(NamedTuple):
    tail: tuple = ()
    start: tuple | None = ()
    prefix: tuple | None = ()
    groups: int = 0


_EMPTY = _History()
_UNCERTAIN = (Estimate(),)


class _Closed(NamedTuple):
    at: int
    field: tuple
    event: tuple
    missing: _History
    matched: _History
    table: object
    allow_ordinary: bool


def _prepare(past, at, field, event, table, allow):
    """Both alternatives use only data available at closure of the previous call."""
    code = event.code
    method = field.method if type(field) is Hint else field.query.method
    missing = _History((),None,None,min(2,past.groups+(method=='POST')))
    if code is None:
        matched = missing
    else:
        item = method,code,field.service
        # The prefix only grows from the origin, for at most two single calls.
        # Whenever it exists, the track cannot contain anything older.
        matched = _History(
            (*past.track.tail,item)[-6:],
            (*past.start,(field.service,code))
            if method=='GET' and past.start is not None and len(past.start)<6 else None,
            (*past.prefix,item)
            if past.prefix is not None and len(past.prefix)<2 else None,
            min(2,past.groups+int(method=='POST' or not 200<=code<300)))
    return _Closed(at,field,event,missing,matched,table,allow)


def _previous(history, closed, track, service, obj):
    """Overlay one validated event without copying the unbounded object map."""
    if not history.tail:
        return ()
    last = closed.field
    if last.service==service:
        if type(last) is Hint:
            return ()
        if last.query.resource==obj:
            return history.tail[-1][:2]
    return track.objects.get(service,{}).get(obj,())[:2]


class PreparedStream(PhaseStream):
    """Only observations already sealed by the preceding close can be reused."""

    def __init__(self, scope, joint, prefix, start, *models, uncertainty=0):
        super().__init__(scope,joint,prefix,start,*models,uncertainty=uncertainty)
        self._closed = {}
        self._pending = None
        self._result = None
        self.prepared_calls = 0

        # No request or object identifiers enter memoized keys.
        @lru_cache(maxsize=1024)
        def resolve(ctx, short):
            mask = robust(joint,ctx).stable
            if mask==ALL and short:
                mask = support(prefix[0].get(Prefix(ctx.method,ctx.tail)))
            return mask

        @lru_cache(maxsize=256)
        def witness(sig):
            return agreement(start,sig)

        self._resolve = resolve
        self._witness = witness

    def _stop(self):
        self._pending = self._result = None
        self._closed.clear()
        return super()._stop()

    def receipt(self, record, *, verified):
        if self._pending is not None:
            # The original begin would already have consumed this entry.
            prior = self._pending[-1]
            if prior is not None and getattr(record,'request',None)==prior:
                return False
        return super().receipt(record,verified=verified)

    def _eligible(self,tick,observed,fields,complete):
        if (complete is not True or type(fields) is not tuple or len(fields)!=1
                or type(fields[0]) is not Intake or self._open is not None
                or type(tick) is not int or type(observed) is not int or observed<=self._at
                or not self.valid):
            return False
        try:
            rid,name = identity(fields[0])
        except ValueError:
            return False
        order = self._order._order
        base = self._base._state
        if (tick<=base.last_close or tick<=order.last or len(order.seen)>=65536
                or rid in order.seen or name in order.closed):
            return False
        return name in self._closed or (name not in self._waiting and name not in self._past)

    def begin(self,tick,observed,fields,*,complete):
        if self._pending is not None:
            self._stop()
        if not self._eligible(tick,observed,fields,complete):
            return super().begin(tick,observed,fields,complete=complete)
        self._size = 1
        field = fields[0]
        q = field.query
        closed = self._closed.get(q.before)
        history,mask = _EMPTY,ALL
        if closed is not None:
            rec = closed.event
            code = status(rec,self._inbox[rec.request],observed,verified=True)
            # Counts are public at begin, even on a gap or an aborted call.
            hidden = type(closed.field) is Hint
            self.counts['n'] += 1
            self.counts['retained'] += int(code is not None)
            self.counts['marked'] += int(hidden)
            self.counts['retained_hidden'] += int(hidden and code is not None)
        if closed is not None and tick-closed.at<=LIMIT:
            history = closed.matched if code is not None else closed.missing
            mask = decide(closed.table,tick,q.method,field.service,q.resource)
            if mask==1 and not closed.allow_ordinary:
                mask = ALL
        choices = (Choice(mask),)
        self._pending = (tick,observed,fields,choices,history,closed.event.request if closed else None)
        self._result = None
        return choices

    def issue(self,cutoff,replies,*,trusted):
        if self._pending is None:
            return super().issue(cutoff,replies,trusted=trusted)
        tick,_,fields,choices,hist,_ = self._pending
        if type(cutoff) is not int or cutoff<=tick or self._result is not None:
            self._stop()
            return _UNCERTAIN
        field = fields[0]
        q = field.query
        mask = choices[0].fallback
        if mask==ALL and hist.tail:
            prev = _previous(hist,self._closed[q.before],self._past[q.before].track,
                             field.service,q.resource)
            tail = tuple((m,c,s==field.service) for m,c,s in hist.tail)
            mask = self._resolve(Context(q.method,tail,prev),bool(hist.prefix))
        sig = view(hist.start,field.service) if q.method=='GET' else None
        proof = Evidence(q.method=='GET' and hist.groups<2, self._witness(sig),
                         sig is not None and any(not 200<=code<300 for code in sig.codes))
        out = (Estimate(proof.variants(mask)[2],mask,proof),)
        self._result = cutoff,out
        self.prepared_calls += 1
        return out

    def close(self,links,at,codes,*,verified):
        if self._pending is not None:
            if self._result is None:
                return self._stop()
            tick,observed,fields,choices,_,_ = self._pending
            cutoff,out = self._result
            self._pending = self._result = None
            # Validate the projection against the unmodified state owner. Do
            # this before allowing any code/link of this group into history.
            # Reference replay must not increment the public counters twice.
            public = self.counts
            self.counts = Counter()
            try:
                original = super().begin(tick,observed,fields,complete=True)
            finally:
                self.counts = public
            if original!=choices or super().issue(cutoff,{},trusted=False)!=out:
                return self._stop()
        if self._open is None:
            return self._stop()
        fields = self._open[1]
        if not super().close(links,at,codes,verified=verified):
            return self._stop()
        for field in fields:
            self._closed.pop(identity(field)[1],None)
        state = self._base._state
        for link in links:
            name = link.after
            item = self._waiting.get(name)
            if item is None or len(item[1])!=1:
                continue
            tick,((field,event),) = item
            token = self._order._index[name]
            table = state.observer.tables.get(token)
            allow = state.confirmed.explicit_conflict.last.get(token,(True,True))[1]
            self._closed[name] = _prepare(self._past[name],tick,field,event,table,allow)
        return True
