"""Passive diagnostic. An item identity is opaque and can be compared only within a site.

The adapter must bind the scope, clock, operation classes and results. The
caller owns two ordered lines and must discard the observer on any error.
No command is issued and no task or purpose label is an input.
"""
from typing import NamedTuple
from phase_request_arrival import Call, Result
from phase_request_handler_history import CATALOG, OPEN, COUNT, DESCRIBE
from phase_request_history import key
from phase_request_relative_span import update, extend
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, status_ok


PROBE, READING = 2, 8


class Trail(NamedTuple):
    tick: int = -1
    sites: tuple = ()      # (site, first denied item, distinct item seen)
    retry: int | None = None
    opened: int | None = None
    item: str | None = None
    different: bool = False
    history: tuple = ()
    span: tuple | None = None


def resolve(base, copied, evidence):
    if (type(base) is not int or type(copied) is not int or type(evidence) is not int
            or not 1<=base<=ALL or not 1<=copied<=ALL or evidence not in (0,PROBE,READING)):
        raise ValueError('bad masks')
    if base==ALL and (evidence==READING or evidence==PROBE and copied==PROBE):
        return evidence
    return base


def _active(sites, call, item):
    return any(different or (call.service==site and item is not None and item!=first)
               for site,first,different in sites)


def _record(state, tick, call, item, result, witness, checked):
    if result.joined:
        return Trail(tick)
    status = result.status
    code = 0 if status is None else 1 if 200<=status<300 else 2
    tail = (METHOD[call.method],code,COUNT*call.service+call.kind)
    new = Trail(tick,history=(*state.history,tail)[-DEPTH:],
                span=update(state.span,call.method,tick))
    if call.method=='POST':
        if checked and call.kind==OPEN:
            if witness is False and status==401 and result.after==call.before:
                return new._replace(retry=call.service)
            if (witness is True and status==200 and result.after!=call.before
                    and state.retry==call.service):
                return new._replace(opened=call.service)
        return new
    if (witness is not None or result.after!=call.before
            or call.kind not in (DESCRIBE,CATALOG)):
        return new
    sites = {k:(v,d) for k,v,d in state.sites}
    if item is not None:
        if call.service in sites:
            first,more = sites[call.service]
            sites[call.service] = (first,more or first!=item)
        elif status==401 and len(sites)<DEPTH:
            sites[call.service] = (item,False)
        if state.opened==call.service and status==200:
            new = new._replace(opened=call.service,item=state.item or item,
                               different=state.different or state.item not in (None,item))
    return new._replace(sites=tuple((s,x,y) for s,(x,y) in sites.items()))


class CataloguePrefix:
    """One bounded history per active key. Never look at a tied completion."""
    def __init__(self, tree):
        self._tree = tree
        self._tick = -1
        self._lines = {}
        self._retired = set()
        self._known = set()
        self._closed = []
        self._pending = None
        self._tokens = set()
        self._touched = set()

    def _commit(self):
        for call,item,result,witness,checked in self._closed:
            before,after = call.before,result.after
            past = self._lines.pop(before,Trail())
            if before!=after:
                self._retired.add(before)
            if past.tick==self._tick:
                new = Trail(self._tick)
            else:
                if self._tick-past.tick>GAP:
                    past = Trail()
                new = _record(past,self._tick,call,item,result,witness,checked)
            self._lines[after] = new
        self._closed.clear()
        self._touched.clear()

    def begin(self, at, q, item=None, *, changed=False):
        if (type(at) is not int or at<0 or at<self._tick or self._pending is not None
                or type(changed) is not bool or type(q) is not Call
                or not key(q.token) or not key(q.before) or q.token in self._tokens
                or type(q.method) is not str or q.method not in METHOD
                or type(q.kind) is not int or not 0<=q.kind<COUNT
                or type(q.service) is not int or q.service<0
                or item is not None and (not key(item) or q.method!='GET' or q.kind!=CATALOG)):
            raise ValueError('invalid input')
        if at>self._tick:
            self._commit()
            self._tick = at
        if changed:
            if self._closed:
                raise ValueError('change must precede the group')
            self._lines = {k:Trail() for k in self._lines}
        if q.before in self._retired:
            raise ValueError('retired key')
        self._tokens.add(q.token)
        self._pending = q,item
        p = self._lines.get(q.before)
        if (not p or q.before in self._touched or not 0<at-p.tick<=GAP
                or q.method!='GET' or q.kind not in (CATALOG,DESCRIBE)):
            return 0
        if _active(p.sites,q,item):
            return PROBE
        if (p.opened==q.service and p.item is not None and item is not None
                and (p.different or p.item!=item)):
            vote = self._tree.infer(p.history,q.method,q.service,q.kind)
            if extend(vote,update(p.span,q.method,at))[0]==READING:
                return READING
        return 0

    def close(self, result, witness=None, *, checked=False):
        if self._pending is None:
            raise ValueError('no request')
        q,item = self._pending
        if (type(result) is not Result or result.token!=q.token or not key(result.after)
                or type(result.joined) is not bool or type(checked) is not bool
                or witness is not None and type(witness) is not bool
                or result.status is not None and not status_ok(result.status)
                or result.after in self._retired or len(self._closed)>=4096):
            raise ValueError('invalid closure')
        if q.before not in self._known:
            if len(self._known)>=2:
                raise ValueError('too many lines')
            self._known.add(q.before)
        if q.before!=result.after:
            if result.after in self._known:
                raise ValueError('key collision')
            self._retired.add(q.before)
            self._known.remove(q.before)
            self._known.add(result.after)
        self._touched.update((q.before,result.after))
        self._closed.append((q,item,result,witness,checked))
        self._pending = None
