"""Passive interpretation of the distinct explanations of a completed call."""
from collections import Counter
from functools import lru_cache

from phase_projection462 import ALL, Prior

METHODS = ('union','supported','pooled','agreed')
EMPTY = ((),(),0,0,False)


def make_step(retained):
    @lru_cache(maxsize=16384)
    def step(state,op,code):
        p = Prior(retained)
        p.log.recent,p.log.prep,p.chain,p.direct,p.single = state
        chain = p.prepare()[0]
        mask = p.begin(op)
        p.finish(code)
        return (p.log.recent,p.log.prep,p.chain,p.direct,p.single),(op,mask,chain)
    return step


def insert(pair,i,value):
    return (pair[0],value) if i else (value,pair[1])


class Monitor:
    """Retain correlated joint histories without weights or label feedback."""
    def __init__(self,step):
        self.step = step
        self.pool = {((None,None),(EMPTY,EMPTY))}

    def feed(self,lane,op,code,*,drop=False):
        if type(code) is not int or type(drop) is not bool:
            raise ValueError('bad status or loss flag')
        new,marks = set(),set()
        if lane is None:
            if not isinstance(op,str) or len(op)!=1 or op not in 'GDOCHJRX' or drop:
                raise ValueError('bad server registration')
            for wait,states in self.pool:
                for j,p in enumerate(wait):
                    if p is None:
                        new.add((insert(wait,j,(op,code)),states))
        elif type(lane) is int and lane in (0,1) and op is None:
            for wait,states in self.pool:
                entry = wait[lane]
                if entry and entry[1]==code:
                    s,mark = self.step(states[lane],entry[0],None if drop else code)
                    marks.add(mark)
                    new.add((insert(wait,lane,None),insert(states,lane,s)))
        else:
            raise ValueError('bad callback')
        if not 0<len(new)<=512:
            raise ValueError('no viable match or state overflow')
        self.pool = new
        return tuple(sorted(marks))

    def finish(self):
        if any(wait!=(None,None) for wait,_ in self.pool):
            raise ValueError('incomplete record')


def union(key):
    whole = seen = 0
    for _,mask,_ in key:
        if type(mask) is not int or not 1<=mask<=ALL:
            raise ValueError('bad vote')
        whole |= mask
        if mask!=ALL:
            seen |= mask
    if not whole:
        raise ValueError('missing vote')
    return whole,seen or whole


def winners(counts):
    n = max(counts,default=0)
    return sum(1<<q for q in range(6) if n and counts[q]==n)


def safe(row,families):
    choice = winners(row)
    if families>=2 and choice.bit_count()==1 and 20*max(row)>=19*sum(row):
        return choice
    return 0


class Interpreter:
    def __init__(self):
        self.rows = ({},{})
        self.support = ({},{})
        self.sealed = False

    def add(self,source,family,key,q):
        if self.sealed or type(source) is not int or source not in (0,1):
            raise ValueError('invalid training source or table closed')
        if type(q) is not int or q not in range(6):
            raise ValueError('invalid phase')
        union(key)
        self.rows[source].setdefault(key,Counter())[q] += 1
        self.support[source].setdefault(key,set()).add(family)

    def issue(self,key):
        self.sealed = True
        whole,seen = union(key)
        rows = [tuple(tab.get(key,{}).get(q,0) for q in range(6)) for tab in self.rows]
        count = tuple(a+b for a,b in zip(*rows,strict=True))
        majority = winners(count)
        a,b = [safe(row,len(tab.get(key,()))) for row,tab in zip(rows,self.support,strict=True)]
        pooled = majority if majority and (majority & whole)==majority else whole
        agreed = a if a==b and a&whole else whole
        base = tuple((whole>>q)&1 for q in range(6))
        return (whole,seen,pooled,agreed),base,count if any(count) else base
