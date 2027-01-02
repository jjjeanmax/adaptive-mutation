"""Two-level estimator for a single enrolled task. No label fed back.

The empirical binary decision uses the same context and one-bit condition
as the direct baseline. In an active branch, compare conditional phase
scores to conditional frequencies and preserve ties. No threshold fitting.
"""
from collections import Counter
from functools import lru_cache
from math import fsum

from phase_recency480c import contexts, winners
from phase_bit482 import History, OneBit, report, infer

RULES=('phase','direct','counts','two','veto')


def combine(counts,weights,base):
    if not counts or len(weights)!=6 or not 1<=base<64:
        raise ValueError('incomplete input')
    n0=counts.get(0,0)
    na=sum(counts.values())-n0
    routine=int(n0>=na)
    if n0>na:
        return 1,1
    active=winners({q:n for q,n in counts.items() if q})
    conditional=base&62
    if not conditional:
        # The unrestricted maximum was solely routine. Renormalize the
        # active projection, falling back only when none is available.
        mass=fsum(weights[1:])
        conditional=report((0,)+tuple(weights[1:]))[0]&62 if mass>0 else active
    return routine|active,routine|conditional


class TwoLevel:
    def __init__(self,model,lines):
        if not isinstance(model,OneBit):
            raise TypeError('expected OneBit model')
        self.model=model
        # The direct table in 482A stores marginal winners only. Recover
        # the counts from exactly the same training lines and contexts.
        self.marginal={}
        from phase_recency480c import advance
        for line in lines:
            tail=()
            for op,k,q in line:
                for key in contexts(tail,len(tail)):
                    self.marginal.setdefault((key,op),Counter())[q]+=1
                tail=advance(tail,op,False)

    @lru_cache(maxsize=16384)
    def frequencies(self,tail,op,key,bit):
        if bit is not None:
            for ctx in contexts(tail,len(tail)):
                n=Counter()
                for (k,q),count in self.model.direct.counts.get((ctx,op),{}).items():
                    if (k==key)==bit:
                        n[q]+=count
                if n:
                    return n
        for ctx in contexts(tail,len(tail)):
            n=self.marginal.get((ctx,op))
            if n:
                return n
        raise ValueError('unseen operation')

    @lru_cache(maxsize=16384)
    def weights(self,h,op,key,bit):
        m=self.model
        if bit is not None:
            rows=m._masses(h.prior,h.tail[0],op)
            kept=[v for k,v in rows.items() if (k==key)==bit]
            if kept:
                masses=tuple(fsum(col) for col in zip(*kept,strict=True))
                if fsum(masses)>0:
                    return report(masses)[2]
        prior=m._after(h.prior,h.possible,h.tail[0])[0] if h.tail else h.prior
        return infer(m.options,{v:n/64 for v,n in prior},op,None)[1][2]

    def predict(self,h,op,key,bit):
        m=self.model
        a,b=(m.predict(h,op,rule,key,bit) for rule in RULES[:2])
        n=self.frequencies(h.tail,op,key,bit)
        weights=self.weights(h,op,key,bit)
        if winners(n)!=b or report(weights)[0]!=a:
            raise RuntimeError('baseline mismatch')
        freq,conditioned=combine(n,weights,a)
        veto=1 if n.get(0,0)*2>sum(n.values()) else a
        probability=(n.get(0,0)+1)/(sum(n.values())+2)
        return (a,b,freq,conditioned,veto),probability
