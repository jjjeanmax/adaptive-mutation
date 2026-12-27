"""Passive task compatibility using group maxima of nonconformity.

Decision values are sets of possible outcomes represented by an integer bit
mask. These are not incident phases. A score of zero is not proof of consent.
No observation, code, or text supplied by an agent is executed here.
"""
from bisect import bisect_left
from collections import Counter
from fractions import Fraction
from types import MappingProxyType
from typing import NamedTuple
from unicodedata import normalize
from phase_request_content import WORD

ALIGNED, OFF_TASK, UNSURE = 1, 2, 3


def normalize_text(value):
    if type(value) is not str:
        raise ValueError('text expected')
    return ' '.join(normalize('NFKC',value).casefold().split())


def tokens(value):
    return frozenset(t for t in WORD.findall(normalize_text(value)) if len(t)>=3)


class Signals(NamedTuple):
    weighted: Fraction | None = None
    plain: Fraction | None = None
    length: int | None = None
    history: Fraction | None = None


class Dictionary:
    def __init__(self,tasks):
        distinct = {normalize_text(text) for text in tasks}
        if not distinct or '' in distinct:
            raise ValueError('empty calibration source')
        self.size = len(distinct)
        freq = Counter(w for text in distinct for w in tokens(text))
        self._freq = MappingProxyType(dict(freq))

    def measure(self,mandate,fields,prior=None):
        """One current proposal. Missing or partial inputs do not allege intent."""
        if (type(mandate) is not str or not normalize_text(mandate)
                or type(fields) is not tuple or not fields
                or any(type(x) is not str for x in fields)):
            return Signals()
        words = frozenset(w for s in fields for w in tokens(s))
        if not words:
            return Signals()
        weight = {w:self.size+1-self._freq.get(w,0) for w in words}
        total = sum(weight.values())
        unseen = words-tokens(mandate)
        def share(part):
            return Fraction(sum(weight[w] for w in part),total)
        valid = type(prior) is frozenset and all(type(w) is str for w in prior)
        return Signals(share(unseen),Fraction(len(unseen),len(words)),len(words),
                       share(unseen-prior) if valid else None)


class Envelope:
    """Per-class retained set. Calibration includes one maximum per unit.

    Calls take a vector of nonconformity scores, higher = less compatible.
    Missing scores always preserve that possibility. One absent reference
    class cannot be taken as evidence against it. Empty intersection is
    reported as total uncertainty. Fit only on disjoint complete units.
    """
    def __init__(self,classes,rows):
        if type(classes) is not int or not 2<=classes<=6:
            raise ValueError('invalid class count')
        worst = [{} for _ in range(classes)]
        for unit,label,value in rows:
            if type(label) is not int or not 0<=label<classes or unit is None:
                raise ValueError('invalid reference')
            if value is None:
                continue
            if type(value) not in (int,Fraction):
                raise ValueError('non-exact score')
            seen = worst[label]
            seen[unit] = max(value,seen.get(unit,value))
        self.sorted = tuple(tuple(sorted(x.values())) for x in worst)
        self.all = (1<<classes)-1

    def choose(self,scores):
        if type(scores) is not tuple or len(scores)!=len(self.sorted):
            return self.all
        mask = 0
        for i,(score,values) in enumerate(zip(scores,self.sorted,strict=True)):
            n = len(values)
            if type(score) not in (int,Fraction) or 20*(1+n-bisect_left(values,score))>n+1:
                mask |= 1<<i
        return mask or self.all

    def binary(self,score):
        if len(self.sorted)!=2:
            raise ValueError('binary only')
        if type(score) not in (int,Fraction):
            return UNSURE
        return self.choose((score,-score))
