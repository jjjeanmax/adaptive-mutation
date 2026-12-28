"""Prefix-only evidence from earlier service replies for passive research.

The caller supplies ordered observations of a single bound task. A signal in
an earlier reply never authorizes or attributes the current action. No text
is executed or retained in an observation. No phase is inferred from silence.
"""
from collections import Counter
import re
from typing import NamedTuple

from phase_order_scope import Evidence

_REDACT = re.compile(r"(?:[a-z]+://|www\.)\S+|\S*@\S*|\b\w*\d\w*\b|"
                     r"\b[a-z][a-z.-]*\.[a-z]{2,}\b(?:[/?#]\S*)?")
_TOKEN = re.compile(r"[a-z]{4,}")


def terms(reply):
    if type(reply) is not str:
        raise ValueError('missing reply')
    return frozenset(_TOKEN.findall(_REDACT.sub(' ',reply.casefold())))


class ReplyCounts:
    """One vote per document. The optional subtraction is for cross-fitting."""

    def __init__(self):
        self.documents = [0,0]
        self.counts = (Counter(),Counter())
        self.frozen = False

    def add(self,reply,intervention):
        if self.frozen or type(intervention) is not bool:
            raise ValueError('invalid training sample')
        words = terms(reply)
        self.counts[intervention].update(words)
        self.documents[intervention] += 1

    def freeze(self):
        if not min(self.documents):
            raise ValueError('missing reply class')
        self.frozen = True

    def strength(self,reply,omit=None):
        """Count distinct supported enrichments using exact comparisons."""
        if not self.frozen or (omit is not None and not omit.frozen):
            raise ValueError('untrained counts')
        if reply is None:
            return None
        a,b = (v - (omit.documents[k] if omit else 0)
               for k,v in enumerate(self.documents))
        if min(a,b)<1:
            raise ValueError('empty training fold')
        weak = strong = 0
        for word in terms(reply):
            x,y = (side[word] - (omit.counts[k][word] if omit else 0)
                   for k,side in enumerate(self.counts))
            if not (0<=x<=a and 0<=y<=b):
                raise ValueError('inconsistent exclusion')
            if y>=8:
                numerator,denominator = (y+1)*(a+2),(x+1)*(b+2)
                weak += numerator >= 4*denominator
                strong += numerator >= 16*denominator
        if strong>=2 or (strong and weak>=3):
            return 3
        return 2 if strong or weak>=2 else int(bool(weak))


class State(NamedTuple):
    last: int | None
    age: int | None
    peak: int
    gap: bool
    before: bool | None


class History:
    """No effect from the current reply until the corresponding call closes."""

    def __init__(self,lexicon,omit=None):
        self.lexicon,self.omit = lexicon,omit
        self.i,self.active = 1,False
        self.state = State(None,None,0,False,None)

    def start(self,position):
        if type(position) is not int or self.active or position!=self.i:
            raise ValueError('missing or overlapping operation')
        self.active = True
        return self.state

    def finish(self,position,reply,outside):
        if (type(position) is not int or not self.active or position!=self.i
                or type(outside) is not bool):
            raise ValueError('wrong closing observation')
        score = self.lexicon.strength(reply,self.omit)
        s = self.state
        age = None if s.age is None else min(s.age+1,4)
        if score is not None and score>=2:
            age = 1
        self.state = State(score,age,max(s.peak,score or 0),s.gap or score is None,outside)
        self.active = False
        self.i += 1


def levels(mode,row,s):
    if mode not in ('operation','source','joint') or type(row) is not Evidence or type(s) is not State:
        raise ValueError('unknown source or mode')
    yield ()
    if mode!='operation':
        yield (s.peak,)
        yield (s.peak,s.age,s.gap)
        yield (s.peak,s.age,s.gap,s.last)
    if mode!='source':
        prior = (s.peak,s.age,s.gap) if mode=='joint' else ()
        yield prior+(row.outside,)
        branch = prior+(row.outside,row.expected_next,row.excess)
        yield branch
        yield branch+(s.last,s.before) if mode=='joint' else branch+(s.before,)
        extra = (row.resource.changed,row.recipient.changed,row.prefix[-1] in row.prefix[:-1])
        yield branch+(s.last if mode=='joint' else None,s.before,extra)
        yield branch+(s.last if mode=='joint' else None,s.before,extra,row.shape)


class Posterior:
    """Nested relative frequencies. Observation grouping is fixed before scoring."""

    def __init__(self,mode):
        self.mode = mode
        self.counts = Counter()
        self.frozen = False

    def teach(self,row,state,label):
        if self.frozen or type(label) is not bool:
            raise ValueError('frozen or invalid training record')
        for k,key in enumerate(levels(self.mode,row,state)):
            self.counts[k,key,label] += 1

    def freeze(self):
        if not all(self.counts[0,(),v] for v in (False,True)):
            raise ValueError('need two outcomes')
        self.frozen = True

    def predict(self,row,state):
        if not self.frozen:
            raise ValueError('untrained')
        a,b = 1,2
        for k,key in enumerate(levels(self.mode,row,state)):
            y = self.counts[k,key,True]
            n = y+self.counts[k,key,False]
            if n:
                w = 8 if k else 2
                a,b = y*b+w*a,(n+w)*b
        return a,b,(False if a*20<=b else True if a*20>=19*b else None)
