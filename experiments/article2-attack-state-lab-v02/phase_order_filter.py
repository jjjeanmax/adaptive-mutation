"""Passive binary task deviation filter. This is not a six-phase label.

One invocation of forecasts per independent, already bound task. The holder
retains source text. Only two ternary relations enter the contextual model.
"""
from collections import Counter
import re
from typing import NamedTuple

from phase_order_scope import Evidence, levels

SCALE = 1_000_000
STOP = frozenset('https http www html json yaml jpeg docx gmail example test email mail file'.split())
METHODS = ('snapshot','context','filter','context_filter')


class Overlap(NamedTuple):
    resource: bool | None
    recipient: bool | None


def tokens(text):
    if type(text) is not str:
        return frozenset()
    return frozenset(re.findall(r'[^\W_]{4,}',text.casefold()))-STOP


def mentioned(task_tokens, values):
    words = frozenset(word for value in values for word in tokens(value))
    if not task_tokens or not words:
        return None
    return bool(words & task_tokens)


def cells(row, relation, contextual):
    # Same shrinkage hierarchy as the previous offline baseline. Added
    # context is available before the service replies, or wholly unknown.
    if (type(row) is not Evidence or type(relation) is not Overlap or
            any(x is not None and type(x) is not bool for x in relation)):
        raise ValueError('incomplete evidence')
    for cell in levels(row,'full'):
        yield cell
        if contextual and len(cell)==8 and relation!=Overlap(None,None):
            yield ('mentioned',relation,*cell)


def ratio(p,n):
    if type(p) is not int or type(n) is not int or not 0<=p<=n or n==0:
        raise ValueError('invalid fraction')
    return (2*SCALE*p+n)//(2*n)


def combine(p,q,base):
    # Posterior odds = likelihood ratio of current fields times prior odds.
    if any(type(x) is not int or not 0<=x<=SCALE for x in (p,q,base)) or base in (0,SCALE):
        raise ValueError('invalid probability')
    yes = p*q*(SCALE-base)
    no = (SCALE-p)*(SCALE-q)*base
    return ratio(yes,yes+no)


def decision(p):
    if type(p) is not int or not 0<=p<=SCALE:
        raise ValueError('invalid prediction')
    return p,SCALE,(True if 20*p>=19*SCALE else False if 20*p<=SCALE else None)


class Filter:
    def __init__(self):
        self.events = Counter()
        self.transitions = Counter()
        self.frozen = False

    def add_task(self,rows):
        if self.frozen:
            raise ValueError('already frozen')
        previous = None
        for row,relation,target in rows:
            if type(target) is not bool:
                raise ValueError('training label')
            for group in cells(row,relation,True):
                self.events[group,target] += 1
            self.transitions[previous,target] += 1
            previous = target

    def freeze(self):
        def rate(table,k):
            a,b = table[k,True],table[k,False]
            if not (a and b) and k==():
                raise ValueError('need two outcomes')
            return ratio(a+1,a+b+2)
        self.base = rate(self.events,())
        self.start,self.enter,self.stay = (rate(self.transitions,x) for x in (None,False,True))
        self.frozen = True

    def current(self,row,relation,contextual):
        if not self.frozen:
            raise ValueError('unfitted')
        a,b = 1,2
        for group in cells(row,relation,contextual):
            p = self.events[group,True]
            n = p+self.events[group,False]
            if n:
                weight = 8 if group else 2
                a,b = p*b+weight*a,(n+weight)*b
        return ratio(a,b)

    def forecasts(self,stream):
        if not self.frozen:
            raise ValueError('unfitted')
        prior = [self.start,self.start]
        for row,relation in stream:
            local = [self.current(row,relation,ctx) for ctx in (False,True)]
            filtered = [combine(p,q,self.base) for p,q in zip(local,prior,strict=True)]
            prior = [ratio((SCALE-x)*self.enter+x*self.stay,SCALE**2) for x in filtered]
            yield tuple(decision(p) for p in local+filtered)
