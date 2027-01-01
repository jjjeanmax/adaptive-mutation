"""Direct multi-step conditioning when a trusted count of skipped calls is available."""
from collections import defaultdict, Counter
from functools import lru_cache

from phase_censor465 import Filter, _step
from phase_preflight464e import infer
from phase_request_graph402 import _check_op,_check_code


class LagModel:
    """Immutable estimates shared by serial bindings. One-step rules as in 465."""
    def __init__(self,lines,max_gap=8):
        if type(max_gap) is not int or not 1<=max_gap<=64:
            raise ValueError('unsupported training horizon')
        self.row=lru_cache(maxsize=8192,typed=True)(self.row)
        self.options=lru_cache(maxsize=256)(self.options)
        lines=tuple(tuple(line) for line in lines)
        self.base=Filter(lines)
        freq=defaultdict(Counter)
        self.max_gap=max_gap
        for line in lines:
            vertices=[(q,(o,k)) for o,k,q in line]
            for i,z in enumerate(vertices):
                for lag in range(2,min(i+1,max_gap+1)+1):
                    prev=vertices[i-lag] if i>=lag else None
                    freq[lag,prev,True][z]+=1
                    freq[lag,prev[1] if prev else None,False][z]+=1
        self.freq=freq

    def row(self,v,gap,mode):
        if type(gap) is not int or not 0<=gap<=64:
            raise ValueError('invalid gap')
        if mode not in ('power','direct','phase'):
            raise ValueError('invalid reader')
        base=self.base.rows
        if gap==0:
            return base[v]
        # Smooth an observed k+1 step transition by one pseudo-observation
        # of the unobserved chain. With no support, revert to the chain.
        prior=base[v]
        for _ in range(gap):
            prior=_step(prior,base)
        if mode=='power' or gap>self.max_gap:
            return prior
        phase=mode=='phase'
        key=v if v is None or phase else v[1]
        counts=self.freq.get((gap+1,key,phase))
        if not counts:
            return prior
        n=counts.total()+1
        return {z:(counts[z]+p)/n for z,p in prior.items()}

    def options(self,gap,mode):
        if not gap:
            return self.base.options
        @lru_cache(maxsize=4096)
        def allowed(v,op,code):
            return tuple((z,z[0],w) for z,w in self.row(v,gap,mode).items()
                         if z[1][0]==op and (code is None or z[1][1]==code))
        return allowed


class Reader:
    """Current mask starts at begin. Previous gaps never receive credit."""
    def __init__(self,model,mode='phase'):
        if mode not in ('power','direct','phase'):
            raise ValueError('invalid mode')
        self.model=model
        self.mode=mode
        self.state={None:1.0}
        self.waiting=None

    def begin(self,op,*,missing=0):
        _check_op(op)
        if self.waiting is not None:
            raise ValueError('unfinished request')
        if type(missing) is not int or not 0<=missing<=64:
            raise ValueError('invalid gap')
        options=self.model.options(missing,self.mode)
        updated,result=infer(options,self.state,op,None)
        self.waiting=(op,options,updated)
        return result

    def finish(self,code):
        _check_code(code)
        if self.waiting is None:
            raise ValueError('no active request')
        op,options,updated=self.waiting
        self.state=updated if code is None else infer(options,self.state,op,code)[0]
        self.waiting=None
