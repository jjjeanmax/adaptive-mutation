"""Passive prefix evidence for one complete authenticated task stream.

A pause delimits evidence, never authority or intent. Only the current method
and the relation to previously observed services are exposed at begin().
No action or phase label is accepted by the streaming interface.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_history import ALL, LIMIT, MIN_SUPPORT
from phase_request_restored import identity
from phase_request_service_history import History


class Prefix(NamedTuple):
    method: str
    tail: tuple

    def without_codes(self):
        return Prefix(self.method,tuple((m,None,same) for m,_,same in self.tail))


class PrefixHistory:
    """One serialized owner. Never turn a truncated suffix into a beginning."""

    def __init__(self, *, reset=True):
        self._validator = History()
        self._reset = reset
        self._states = {}
        self._open = None

    @property
    def valid(self):
        return self._validator.valid

    def begin(self, tick, fields, *, complete):
        valid = self._validator.begin(tick,fields,complete=complete)
        if not self.valid:
            self._open = None
            return (None,)*len(valid)
        owners = Counter(identity(f)[1] for f in fields)
        pending = {}
        out = []
        for f,ctx in zip(fields,valid,strict=True):
            rid,who = identity(f)
            last,tail = self._states.get(who,(tick,()))
            if self._reset and tick-last>LIMIT:
                tail = ()
            if owners[who]!=1:
                tail = None
            pending[rid] = (who,tail,ctx.method,f.service)
            out.append(Prefix(ctx.method,tuple((m,c,s==f.service) for m,c,s in tail))
                       if tail else None)
        self._open = tick,pending
        return tuple(out)

    def close(self, links, status, *, verified):
        opened,self._open = self._open,None
        if not self._validator.close(links,status,verified=verified):
            self._states.clear()
            return False
        tick,pending = opened
        # History validates the disjoint chains. Collapse same-tick rotations
        # without imposing an order on the requests in a chain.
        groups = defaultdict(list)
        moved = {}
        for link in links:
            who,tail,method,service = pending[link.request]
            groups[who].append((tail,method,service,status.get(link.request)))
            if who!=link.after:
                moved[who] = link.after
        for start in groups.keys()-set(moved.values()):
            self._states.pop(start,None)
            end = start
            while end in moved:
                end = moved[end]
            tail,m,s,code = groups[start][0]
            if ((start!=end and end in groups) or moved.get(start,end)!=end
                    or len(groups[start])!=1 or tail is None or len(tail)>=2
                    or type(code) is not int or not 100<=code<=599):
                tail = None
            else:
                tail = (*tail,(m,code,s))
            self._states[end] = tick,tail
        return True


def fit(train,validation):
    """Keep preparation and validation support, including conflicting labels."""
    counts = defaultdict(Counter)
    families = defaultdict(set)
    checked = defaultdict(Counter)
    for data,counter in ((train,counts),(validation,checked)):
        for ctx,q,family in data:
            if type(q) is not int or not 0<=q<6:
                raise ValueError('bad development label')
            if ctx is not None:
                counter[ctx][q] += 1
                if counter is counts:
                    families[ctx].add(family)
    result = {}
    for ctx,x in counts.items():
        y = checked[ctx]
        if x.total()>=MIN_SUPPORT and len(families[ctx])>=3 and y:
            result[ctx] = (tuple(x[i] for i in range(6)),
                           tuple(y[i] for i in range(6)),len(families[ctx]))
    return result


def support(row):
    if row is None:
        return ALL
    train,validation,_ = row
    if (len(train)!=6 or len(validation)!=6 or any(type(n) is not int or n<0
            for n in (*train,*validation)) or not sum(train) or not sum(validation)):
        return ALL
    return sum(1<<q for q in range(6) if train[q] or validation[q])


def refine(table,ctx,answer,*,unresolved):
    """Use only on a certificate that all alternatives were completely open."""
    if type(answer) is not int or not 1<=answer<=ALL:
        return ALL
    if answer!=ALL or unresolved is not True or ctx is None:
        return answer
    return support(table.get(ctx))
