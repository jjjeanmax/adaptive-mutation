"""Online mixture of uninterrupted histories and histories assembled from fragments."""
from collections import Counter,defaultdict
from functools import lru_cache
from itertools import groupby

from phase_censor465 import _step
from phase_lag465c import LagModel


class Renewal:
    """A fragment can start at any visit. Exit law is shared over source phase.

    The hidden regime changes only by Bayesian updating, not by reading
    phase boundaries. Use a fresh Reader on each new serial enrollment.
    """
    def __init__(self,lines,mode='mix'):
        if mode not in ('mix','cut','intact','flat'):
            raise ValueError('bad mode')
        rows=tuple(tuple(line) for line in lines)
        ordinary=LagModel(rows)
        counts=defaultdict(Counter)
        follow=defaultdict(Counter)
        start=Counter()
        exits=defaultdict(Counter)
        for line in rows:
            preceding=None
            for q,group in groupby(line,key=lambda z:z[2]):
                if preceding is None:
                    start[q]+=1
                else:
                    exits[preceding][q]+=1
                preceding=q
                last=None
                for op,code,_ in group:
                    z=q,(op,code)
                    counts[q][z]+=1
                    if last is not None:
                        follow[last][z]+=1
                    last=z
        phases=sorted(counts)
        vertices=sorted(z for q in phases for z in counts[q])
        def law(weights):
            total=sum(weights.values())
            return {k:n/total for k,n in weights.items()}
        initial=law({q:start[q]+1/len(phases) for q in phases})
        visits={q:law(counts[q]) for q in phases}
        # One prior exit, distributed according to the observed starts
        # of other lines. A new task may start even without recorded exits.
        targets={}
        for q in phases:
            reset=law({r:initial[r] for r in phases if r!=q})
            targets[q]=law({r:exits[q][r]+reset[r] for r in reset})
        table={None:{z:initial[z[0]]*visits[z[0]][z] for z in vertices}}
        for v in vertices:
            q=v[0]
            within=law({z:follow[v][z]+visits[q][z] for z in counts[q]})
            row={}
            for z in vertices:
                r=z[0]
                if r==q:
                    row[z]=within[z]*(.75 if targets[q] else 1.)
                else:
                    row[z]=.25*targets[q][r]*visits[r][z]
            table[v]=row
        self.table=table
        self.ordinary=ordinary

        @lru_cache(maxsize=256)
        def cropped(v,gap):
            p=table[v]
            for _ in range(gap):
                p=_step(p,table)
            return p

        @lru_cache(maxsize=128)
        def make(gap,unused):
            if type(gap) is not int or not 0<=gap<=64:
                raise ValueError('invalid gap')
            @lru_cache(maxsize=8192)
            def choices(previous,op,code):
                v=None if previous is None else previous[1]
                if mode=='flat':
                    regimes=(0,1)
                elif mode=='intact':
                    regimes=(0,)
                elif mode=='cut':
                    regimes=(1,)
                else:
                    regimes=(0,1) if previous is None else (previous[0],)
                paths=[]
                for b in regimes:
                    probs=cropped(v,gap) if b else ordinary.row(v,gap,'phase')
                    for z,w in probs.items():
                        if z[1][0]==op and (code is None or z[1][1]==code):
                            paths.append(((b,z),z[0],w/len(regimes)))
                return tuple(paths)
            return choices
        self.options=make
