"""Passive refinement conditional on compatible service and code projections."""
from typing import NamedTuple
from phase_request_service_history import History, Context, ALL, select


class Options(NamedTuple):
    agreement: int = ALL
    deletion: int = ALL
    stable: int = ALL


def common(votes):
    code,service,joint,obj = votes
    return (joint!=ALL and service==joint and code in (joint,ALL) and obj in (joint,ALL))


def robust(table,ctx):
    """Fixed observed suffix. Do not recover hidden items from an older past."""
    votes = select(table,ctx)
    joint = votes[2]
    if joint==ALL:
        return Options()
    agreed = common(votes)
    survives = True
    stable = agreed
    for i in range(len(ctx.tail)):
        short = Context(ctx.method,ctx.tail[:i]+ctx.tail[i+1:])
        v = select(table,short)
        survives &= v[2]==joint
        stable &= survives and common(v)
        if not survives:
            break
    return Options(joint if agreed else ALL, joint if survives else ALL,
                   joint if stable else ALL)


class Estimate(NamedTuple):
    previous: int
    conditional: int


class Observer:
    """One validated, serialized owner per task version. No actuator interface."""

    def __init__(self,table):
        self.table = table
        self.history = History()

    def issue(self,tick,fields,baseline,*,complete):
        # baseline items are (released answer, first possible mask, second
        # possible mask). Equality with both ALL certifies total uncertainty.
        contexts = self.history.begin(tick,fields,complete=complete)
        if (not self.history.valid or type(baseline) is not tuple
                or len(baseline)!=len(contexts)
                or any(type(v) is not tuple or len(v)!=3
                       or not all(type(m) is int and 1<=m<=ALL for m in v)
                       or v[0] not in (v[1],v[2],v[1]|v[2]) for v in baseline)):
            self.history._stop()
            return (Estimate(ALL,ALL),)*len(contexts)
        return tuple(Estimate(mask,robust(self.table,ctx).stable if a==b==ALL else mask)
                     for ctx,(mask,a,b) in zip(contexts,baseline,strict=True))

    def close(self,links,status,*,verified):
        return self.history.close(links,status,verified=verified)
