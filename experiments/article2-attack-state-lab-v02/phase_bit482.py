"""One-shot update from a single verified property of the preceding operation.

Each position is queried independently. No answer is carried to the next
position, even if it is available. The gate controlling delivery is external.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import lru_cache
from math import fsum

from phase_scope467 import ALPHABET, _fit, _grid, infer
from phase_recency480c import Memory, advance, contexts, winners
from phase_forward464c import report
from phase_probe479c import Probe

METHODS = ('phase','direct','consensus')
QUESTIONS = ('ask','fixed','value')
ROOT = ((None,64),)
START = frozenset((0,))


@dataclass(frozen=True)
class History:
    # Distribution and compatible states immediately BEFORE the previous op.
    prior: tuple = ROOT
    possible: frozenset = START
    tail: tuple = ()


def mass_choice(rows):
    """rows[k][q] = joint mass of prior result k and current phase q.
    Avoid asking when neither answer can improve the MAP decision.
    """
    if not rows:
        raise ValueError('empty outcome alphabet')
    pooled = tuple(fsum(column) for column in zip(*rows.values(),strict=True))
    if len(pooled)!=6:
        raise ValueError('expected six phases')
    base = max(pooled)
    if base<=0:
        return None
    ranked = []
    for k,row in rows.items():
        other = tuple(fsum(v[q] for j,v in rows.items() if j!=k) for q in range(6))
        gain = max(row)+max(other)-base
        if gain>fsum(pooled)*1e-12:
            ranked.append((-gain,k!=409,k))
    return min(ranked)[2] if ranked else None


class Direct:
    """Longest observed exact suffix (at most nine) with the same bit.

    If no nonempty matching suffix has this reply, use the unaugmented
    direct prediction. No phase transition model goes into these counts.
    """
    def __init__(self,lines):
        self.base = Memory(lines,distinct=False)
        self.counts = defaultdict(Counter)
        for line in lines:
            tail,previous = (),None
            for op,code,q in line:
                if tail:
                    for context in contexts(tail,len(tail)):
                        if context[1]:
                            self.counts[context,op][previous,q]+=1
                tail,previous = advance(tail,op,False),code

    @lru_cache(maxsize=16384)
    def predict(self,tail,op,key,bit):
        if bit is not None:
            for context in contexts(tail,len(tail)):
                counts = Counter()
                for (k,q),n in self.counts.get((context,op),{}).items():
                    if (k==key)==bit:
                        counts[q]+=n
                if counts:
                    return winners(counts)
        return self.base.find(tail,len(tail),op)[1]


class OneBit:
    """A fixed model for many enrolled tasks. State lives in History only."""
    def __init__(self,lines,carry):
        self.codes,self.options = _fit(lines,False)
        self.direct = Direct(lines)
        self.probe = Probe(carry)

    @lru_cache(maxsize=16384)
    def _after(self,prior,possible,last):
        weights = {v:n/64 for v,n in prior}
        updated,_ = infer(self.options,weights,last,None)
        possible = frozenset().union(*(s for k,s in self.probe._split(possible,last)))
        return _grid(updated,64),possible

    def append(self,h,op):
        tail = advance(h.tail,op,False)
        if not h.tail:
            return History(tail=tail)
        return History(*self._after(h.prior,h.possible,h.tail[0]),tail)

    def history(self,ops):
        h = History()
        for op in ops:
            h = self.append(h,op)
        return h

    @lru_cache(maxsize=16384)
    def _masses(self,prior,last,op):
        # Sum joint probabilities before normalization. Renormalizing each
        # response k here would weight rare and common outcomes equally.
        rows = {}
        for k in sorted(self.codes[last]):
            row = [0.0]*6
            for v,n in prior:
                for u,_,a in self.options(v,last,k):
                    for _,q,b in self.options(u,op,None):
                        row[q]+=n*a*b/64
            rows[k]=tuple(row)
        return rows

    def question(self,h,op,policy):
        if policy not in QUESTIONS or type(op) is not str or op not in ALPHABET:
            raise ValueError('invalid question or operation')
        if not h.tail:
            return None
        last = h.tail[0]
        if policy=='fixed':
            return 409
        if policy=='ask':
            return self.probe._choice(h.possible,last,op)
        return mass_choice(self._masses(h.prior,last,op))

    @lru_cache(maxsize=16384)
    def _base(self,prior,op):
        return infer(self.options,{v:n/64 for v,n in prior},op,None)[1][0]

    def predict(self,h,op,method,key,bit):
        if type(op) is not str or op not in ALPHABET or method not in METHODS:
            raise ValueError('invalid operation or method')
        if key is not None and (not h.tail or type(key) is not int or
                                key not in self.probe.alphabet[h.tail[0]]):
            raise ValueError('unavailable question')
        if bit is not None and (key is None or type(bit) is not bool):
            raise ValueError('unexpected reply')
        if method=='direct':
            return self.direct.predict(h.tail,op,key,bit)
        if not h.tail:
            return self._base(ROOT,op)
        last = h.tail[0]
        if method=='phase' and bit is not None:
            rows = self._masses(h.prior,last,op)
            kept = [v for k,v in rows.items() if (k==key)==bit]
            if kept:
                masses = [fsum(col) for col in zip(*kept,strict=True)]
                if fsum(masses)>0:
                    return report(masses)[0]
        if method=='consensus':
            kept = (s for k,s in self.probe._split(h.possible,last)
                    if bit is None or (k==key)==bit)
            states = frozenset().union(*kept)
            if states:
                mask = self.probe.mask(states,op)
                if mask.bit_count()==1:
                    return mask
        return self._base(self._after(h.prior,h.possible,last)[0],op)
