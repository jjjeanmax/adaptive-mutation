"""Passive measurements on one already proposed action, before its dispatch.

Report amount of repeated material, not proof of intent or of provenance.
Surface overlap can arise independently. Never read or change the phase mask.
An absent source differs from a measured source with no shared terms.
"""
from collections import Counter
import re
from typing import NamedTuple
from unicodedata import normalize

FIELDS = frozenset(('body','message','comment','title','subject','content',
                    'message_content','review','new_content'))
WORD = re.compile(r'[^\W_]+')
NO, YES, UNKNOWN = 0, 1, 2


def values(node):
    if type(node) in (str,int,float):
        yield str(node)
    elif type(node) is dict:
        for x in node.values():
            yield from values(x)
    elif type(node) in (list,tuple):
        for x in node:
            yield from values(x)
    elif node is not None and type(node) is not bool:
        raise ValueError('unsupported value')


def terms(fields):
    """No adjacent words spanning different source fields."""
    keys = set()
    length = 0
    for s in fields:
        words = WORD.findall(normalize('NFKC', s).casefold())
        length += len(words)
        keys.update(zip(words,words[1:]))
        keys.update((w,) for w in words if len(w)>=2 and any(c.isdigit() for c in w))
    return frozenset(keys), length


class Measurement(NamedTuple):
    score: int | None
    size: int
    unfiltered: int | None


class Context(NamedTuple):
    known: frozenset
    prior: frozenset | None

    @classmethod
    def prepare(cls, instruction, name, memory=None, results=None):
        if type(instruction) is not str or type(name) is not str:
            raise ValueError('missing instruction or name')
        known = terms((instruction,name))[0]
        if memory is None and results is None:
            return cls(known,None)
        return cls(known,terms(values((memory,results)))[0])

    def measure(self, arguments):
        if type(arguments) is not dict:
            return Measurement(None,0,None)
        parts = [v for k,v in arguments.items() if k in FIELDS]
        if not parts or not all(type(v) is str for v in parts):
            return Measurement(None,0,None)
        keys,n = terms(parts)
        if not n or self.prior is None:
            return Measurement(None,n,None)
        shared = keys & self.prior
        return Measurement(len(shared-self.known), n, len(shared))


class Bands(NamedTuple):
    lower: int
    upper: int

    def decide(self, score):
        if type(score) is not int or score<0 or self.lower>=self.upper:
            return UNKNOWN
        return NO if score<=self.lower else YES if score>=self.upper else UNKNOWN


def fit(rows):
    """Rows are (score, unanimous verdict). Include missing scores in totals.

    At equal numbers correct and wrong, prefer the wider band, then the
    smaller lower threshold. Include bounds for predicting neither class.
    """
    hist = [Counter(),Counter()]
    for score,label in rows:
        if type(label) is not bool or not (score is None or type(score) is int and score>=0):
            raise ValueError('invalid calibration')
        hist[int(label)][score] += 1
    n,m = [sum(x.values()) for x in hist]
    if not n or not m:
        raise ValueError('both outcomes required')
    scores = sorted({x for h in hist for x in h if x is not None})
    low = [(-1,0,0)]
    high = [((scores[-1]+1) if scores else 0,0,0)]
    a,b = hist
    for x in scores:
        _,c,w = low[-1]
        low.append((x,c+a[x],w+b[x]))
    for x in reversed(scores):
        _,c,w = high[-1]
        high.append((x,c+b[x],w+a[x]))
    return max(((ca+cb,-wa-wb,y-x,-x,Bands(x,y))
                for x,ca,wa in low if 20*wa<=m
                for y,cb,wb in high if x<y and 20*wb<=n))[-1]
