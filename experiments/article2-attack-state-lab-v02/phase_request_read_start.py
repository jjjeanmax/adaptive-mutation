"""Passive onset diagnostic. Only the current task's completed groups are usable.

The caller supplies authenticated scope changes and completion ordering.
An empirical agreement may never turn an ambiguous base into a singleton.
"""
from collections import Counter
from typing import NamedTuple

from phase_request_history import ALL, LIMIT
from phase_request_restored import identity
from phase_request_service_history import History
from phase_request_prefix import support
from phase_request_read_groups import GroupHistory
from phase_request_read_history import widen


class Start(NamedTuple):
    services: tuple
    codes: tuple


def view(tail, service):
    if not tail or len(tail)>6:
        return None
    ids = {}
    pattern = tuple(ids.setdefault(s,len(ids)) for s,_ in (*tail,(service,None)))
    return Start(pattern,tuple(code for _,code in tail))


def features(start):
    if start is None:
        return None,None
    return start, Start(start.services,())


def agreement(tables,start):
    if start is None:
        return False
    return all(support(table.get(k))==2
               for table,k in zip(tables,features(start),strict=True))


class Signature:
    """One history per scope. Retain the origin, never substitute a suffix."""

    def __init__(self):
        self._order = History()
        self._state = {}
        self._pending = None

    @property
    def valid(self):
        return self._order.valid

    def begin(self,tick,fields,*,complete):
        contexts = self._order.begin(tick,fields,complete=complete)
        if not self.valid:
            return (None,)*len(contexts)
        owners = Counter(identity(f)[1] for f in fields)
        self._pending = {}
        out = []
        for f,ctx in zip(fields,contexts,strict=True):
            rid,k = identity(f)
            at,tail = self._state.get(k,(tick,()))
            if tick-at>LIMIT:
                tail = ()
            if ctx.method!='GET' or owners[k]!=1:
                tail = None
            self._pending[rid] = k,tail,f.service
            out.append(view(tail,f.service))
        return tuple(out)

    def close(self,links,status,*,verified):
        pending,self._pending = self._pending,None
        if not self._order.close(links,status,verified=verified):
            self._state.clear()
            return False
        moved = {pending[r][0]:end for r,end in links if pending[r][0]!=end}
        incoming = set(moved.values())
        for rid,end in links:
            k,tail,service = pending[rid]
            self._state.pop(k,None)
            if end in moved:
                continue
            code = status.get(rid)
            if (k in incoming or tail is None or len(tail)>=6
                    or type(code) is not int or not 100<=code<=599):
                tail = None
            else:
                tail = (*tail,(service,code))
            self._state[end] = self._order.last,tail
        return True


class Evidence(NamedTuple):
    protect: bool = True
    agree: bool = False
    failed: bool = False

    def variants(self,mask):
        if type(mask) is not int or not 1<=mask<=ALL:
            return ALL,ALL,ALL
        guarded = widen(mask,self.protect)
        return (guarded,mask if self.agree else guarded,
                mask if self.agree and self.failed else guarded)


class StartGuard:
    """Read-only adjunct to a full passive observer. Keep the three answers separate."""

    def __init__(self,tables):
        self._tables = tables
        self._start = Signature()
        self._groups = GroupHistory()

    @property
    def valid(self):
        return self._start.valid and self._groups.valid

    def begin(self,tick,fields,*,complete):
        starts = self._start.begin(tick,fields,complete=complete)
        history = self._groups.begin(tick,fields,complete=complete)
        if not self.valid:
            return (Evidence(),)*len(starts)
        return tuple(Evidence(old.alternatives()[1],agreement(self._tables,x),
                              x is not None and any(not 200<=c<300 for c in x.codes))
                     for x,old in zip(starts,history,strict=True))

    def close(self,links,status,*,verified):
        a = self._start.close(links,status,verified=verified)
        b = self._groups.close(links,status,verified=verified)
        return a and b
