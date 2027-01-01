"""Online sum-product filter over two serial lines; resolve only on receipt."""
from collections import Counter, defaultdict
from functools import lru_cache
from math import fsum
from phase_request_graph402 import _check_op, _check_code
from phase_consensus463 import insert


class Transitions:
    """A row is the distribution of the next (phase, operation, status)."""
    def __init__(self,lines,*,phase=True,codes=True):
        counts=defaultdict(Counter)
        self.codes=codes
        self.phase=phase
        marginal=Counter()
        for line in lines:
            last=None
            for op,status,q in line:
                _check_op(op)
                _check_code(status)
                if status is None or type(q) is not int or q not in range(6):
                    raise ValueError('incomplete training example')
                token=(op,status if codes else None)
                v=(q,token)
                counts[last][v]+=1
                marginal[v]+=1
                last=v if phase else token
        if not marginal:
            raise ValueError('no examples')
        total=sum(marginal.values())
        symbols=defaultdict(list)
        for v in marginal:
            symbols[v[1]].append(v)

        @lru_cache(maxsize=16384)
        def advance(last,item):
            token=item if codes else (item[0],None)
            if token not in symbols:
                # A symbol with no empirical support must not force a phase.
                return tuple((None,q,1/6) for q in range(6))
            row=counts.get(last,{})
            n=sum(row.values())
            vals=[]
            for v in symbols[token]:
                prior=marginal[v]/total
                weight=(.98*row.get(v,0)/n+.02*prior) if n else prior
                vals.append((v if phase else token,v[0],weight))
            return tuple(vals)
        self.advance=advance


def report(weights):
    total=fsum(weights)
    if total<=0:
        raise ValueError('zero mass')
    probs=tuple(w/total for w in weights)
    # Include exact ties in both sets. The second excludes at most 5% mass.
    peak=max(probs)
    top=sum(1<<j for j,p in enumerate(probs) if peak-p<=1e-12)
    covered=0
    for level in sorted(set(probs),reverse=True):
        covered=sum(1<<j for j,p in enumerate(probs) if p>=level-1e-12)
        if fsum(p for j,p in enumerate(probs) if covered&(1<<j))>=.95:
            break
    return top,covered,probs


class Forward:
    """Anonymous assignments are equiprobable before seeing their evidence.

    Both incomplete and completed line permutations are retained. The second
    pending symbol scores only when its own callback occurs. Do not mix
    sessions; a malformed stream invalidates the instance.
    """
    def __init__(self,transitions):
        self.advance=transitions.advance
        self.pool={((None,None),(None,None)):1.0}
        self.peak=1

    def feed(self,lane,op,code):
        _check_code(code)
        if lane is None:
            _check_op(op)
            if code is None:
                raise ValueError('missing server status')
        elif type(lane) is not int or lane not in (0,1) or op is not None:
            raise ValueError('invalid callback')
        parts=defaultdict(float)
        weights=[0.0]*6
        for (wait,states),p in self.pool.items():
            if lane is None:
                free=wait.count(None)
                for i,item in enumerate(wait):
                    if item is None:
                        parts[insert(wait,i,(op,code)),states]+=p/free
                continue
            item=wait[lane]
            if item is None or code is not None and item[1]!=code:
                continue
            remaining=insert(wait,lane,None)
            for vertex,q,prob in self.advance(states[lane],item):
                mark=p*prob
                weights[q]+=mark
                parts[remaining,insert(states,lane,vertex)]+=mark
        mass=fsum(parts.values())
        if not mass>0:
            raise ValueError('no feasible assignments')
        self.pool={k:w/mass for k,w in parts.items() if w>0}
        self.peak=max(self.peak,len(self.pool))
        return report(weights) if lane is not None else None

    def finish(self):
        if any(wait!=(None,None) for wait,_ in self.pool):
            raise ValueError('unmatched requests')
