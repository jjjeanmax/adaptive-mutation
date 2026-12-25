"""Passive context using aligned changes of method and completed size.

The original 158 collector remains frozen. Each instance has one fixed
representation, never selected according to a label or a recent outcome.
"""
from typing import NamedTuple
from types import MappingProxyType
from phase_response_order import (History, Result, PROFILE, WIDTHS, ALL,
                                  decide, MIN_SUPPORT, admissible)

VIEWS = ('change', 'rank', 'equal')


class Sequence(NamedTuple):
    prior: tuple = ()

    def append(self, verb, size):
        if size is None:
            return Sequence()
        point = int(verb=='POST'),size
        if self.prior and self.prior[-1]==point:
            return self
        return Sequence((*self.prior,point)[-max(WIDTHS):])

    def inputs(self, verb):
        methods,ranks,codes = [],[],[]
        for width in WIDTHS:
            if len(self.prior)<width:
                continue
            rows = self.prior[-width:]
            seq = tuple(w for w,size in rows)+(int(verb=='POST'),)
            sizes = tuple(size for w,size in rows)
            rank = {x:i for i,x in enumerate(sorted(set(sizes)))}
            code = {}
            methods.append(seq)
            ranks.append(seq + tuple(rank[x] for x in sizes))
            codes.append(seq + tuple(code.setdefault(x,len(code)) for x in sizes))
        return tuple(methods),tuple(ranks),tuple(codes)


class Aligned:
    """Track only the same registered calls accepted by the frozen transport."""
    def __init__(self):
        self.transport=History()
        self.sequences={}

    def begin(self,tick,calls,*,complete):
        if self.transport.begin(tick,calls,complete=complete) is None:
            self.sequences.clear()
            return None
        return tuple(self.sequences.get(c.before,Sequence()).inputs(c.method) for c in calls)

    def finish(self,completed):
        calls=self.transport.pending
        if not self.transport.finish(completed):
            self.sequences.clear()
            return False
        for c,r in zip(calls,completed,strict=True):
            prev=self.sequences.pop(c.before,Sequence())
            self.sequences[r.after]=prev.append(c.method,r.size)
        return True


class AlignedModel:
    def __init__(self,tables,thresholds):
        if len(tables)!=3 or len(thresholds)!=3:
            raise ValueError('three aligned views required')
        for i,(table,cut) in enumerate(zip(tables,thresholds)):
            if type(cut) is not int or not 500000<=cut<=1000001:
                raise ValueError('invalid threshold')
            for k,counts in table.items():
                if type(k) is not tuple:
                    raise ValueError('invalid key')
                width = len(k)-1 if i==0 else len(k)//2
                if (width not in WIDTHS or len(k)!=1+width*(1 if i==0 else 2) or
                        not all(type(v) is int and v in (0,1) for v in k[:width+1]) or
                        not all(type(v) is int and 0<=v<width for v in k[width+1:]) or
                        type(counts) is not tuple or len(counts)!=6 or
                        any(type(x) is not int or x<0 for x in counts) or sum(counts)<MIN_SUPPORT):
                    raise ValueError('invalid aligned frequency cell')
        self.tables=tuple(MappingProxyType(dict(t)) for t in tables)
        self.thresholds=tuple(thresholds)

    def query(self,inputs,*,profile,complete):
        guard=admissible(ALL,calibrated=type(profile) is str and profile==PROFILE,
                         complete=complete)
        if guard.reason!='supported':
            return (guard,)*3
        out=[]
        for view,table,cut in zip(inputs,self.tables,self.thresholds,strict=True):
            counts=next((table[x] for x in view if x in table),())
            if not counts:
                out.append(Result())
            else:
                phases=decide(counts,cut).phases
                out.append(Result(phases,counts,'observed' if phases!=ALL else 'ambiguous'))
        return tuple(out)
