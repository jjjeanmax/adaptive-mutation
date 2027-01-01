"""Passive resolution at callback time. No change to previous forecasts."""
from functools import lru_cache
from phase_projection462 import Prior
from phase_consensus463 import union

METHODS = ('supported','chain','direct','single','any_r')


def stepper(retained):
    @lru_cache(maxsize=16384)
    def step(state,op,code):
        p = Prior(retained)
        p.log.recent,p.log.prep,p.chain,p.direct,p.single = state
        flags = p.prepare()
        mask = p.begin(op)
        p.finish(code)
        return (p.log.recent,p.log.prep,p.chain,p.direct,p.single),(op,mask,flags)
    return step


@lru_cache(maxsize=16384)
def resolve(key):
    _,base = union(key)
    if base.bit_count()==1 or any(op!='R' for op,_,_ in key):
        return (base,)*len(METHODS)
    out = [base]
    for j in range(3):
        flags = tuple(x for x in key if x[2][j] and x[1]!=63)
        out.append(union(flags)[1] if flags else base)
    out.append(32 if any(mask==32 for op,mask,f in key) else base)
    return tuple(out)
