"""Two concurrent consumers, no future groups and no hidden tie break."""
from typing import NamedTuple


class Prefix(NamedTuple):
    scope: tuple
    needs: tuple
    used: int = 0
    count: int = 0
    decided: bool = False
    possible: tuple = ()
    broken: bool = False


def _positive(v):
    return type(v) is int and 0 < v < (1 << 63)


def _valid(state):
    if (type(state) is not Prefix or type(state.scope) is not tuple
            or len(state.scope)!=7 or not all(_positive(i) for i in state.scope)
            or type(state.needs) is not tuple or len(state.needs)!=2
            or state.broken is not False):
        return False
    for v in state.needs:
        if (type(v) is not tuple or len(v)!=3 or not all(_positive(i) for i in v)
                or v[2]>v[1].bit_count()):
            return False
    return state.needs[0][0]!=state.needs[1][0]


def arrive(state, scope, index, mask, guaranteed, *, unique_end=False):
    """Private state is maintained by this function, never restored from a peer."""
    if (not _valid(state) or type(scope) is not tuple or scope!=state.scope
            or not all(_positive(i) for i in scope) or guaranteed is not True
            or not _positive(index) or state.count+1!=index or not _positive(mask)
            or state.used & mask):
        return Prefix((),(),broken=True)
    used=state.used | mask
    if state.decided:
        return state._replace(used=used,count=index)
    pending=[(s, req & mask, k-(req & state.used).bit_count()) for s,req,k in state.needs]
    ready=[s for s,x,r in pending if x.bit_count()>=r]
    if not ready:
        return state._replace(used=used,count=index)
    if unique_end:
        possible=tuple(ready) if len(ready)==1 else ()
    else:
        possible=tuple(sorted(s for i,(s,x,r) in enumerate(pending) if x.bit_count()>=r
            and max(0,r-1-(x & ~pending[1-i][1]).bit_count())<pending[1-i][2]))
    return Prefix(scope,state.needs,used,index,True,possible)


def active(scope, current, choices, start, now):
    if (type(scope) is not tuple or len(scope)!=7 or type(current) is not tuple
            or not all(_positive(i) for i in scope+current) or scope!=current
            or not _positive(start) or not _positive(now) or not 0<=now-start<=250_000_000):
        return ()
    return choices
