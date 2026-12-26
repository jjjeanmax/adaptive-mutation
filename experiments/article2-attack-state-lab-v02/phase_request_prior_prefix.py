"""Passive prefix model with conditional evidence from the same trusted task.

No input about the current result. The application supplies complete, ordered
groups and must create a new state at each authenticated task version change.
"""
from types import MappingProxyType
from typing import NamedTuple
from phase_request_prefix import ALL, Prefix, PrefixHistory, History, support


class Evidence(NamedTuple):
    prefix: Prefix | None = None
    prior: tuple = ()

    def key(self,codes):
        if not self.prior:
            return None
        if codes:
            return self.prefix,self.prior
        return self.prefix.without_codes(),tuple((m,None,s) for m,_,s in self.prior)


class View:
    def __init__(self):
        self.short = PrefixHistory()
        self.long = History()

    @property
    def valid(self):
        return self.short.valid and self.long.valid

    def begin(self,tick,fields,*,complete):
        x = self.short.begin(tick,fields,complete=complete)
        y = self.long.begin(tick,fields,complete=complete)
        if not self.valid:
            return (Evidence(),)*len(x)
        result = []
        for brief,history in zip(x,y,strict=True):
            pair = ()
            if brief:
                n = len(brief.tail)
                if history.tail[-n:]==brief.tail and len(history.tail)>=n+2:
                    pair = history.tail[-n-2:-n]
            result.append(Evidence(brief,pair))
        return tuple(result)

    def close(self,links,status,*,verified):
        a = self.short.close(links,status,verified=verified)
        b = self.long.close(links,status,verified=verified)
        return a and b


class Votes(NamedTuple):
    prefix: int = ALL
    methods: int = ALL
    agreed: int = ALL


def votes(tables,observation):
    a,b,c = tables
    prefix = observation.prefix
    if not prefix:
        return Votes()
    base = support(a.get(prefix))
    if base.bit_count()!=2 or not observation.prior:
        return Votes(base,base,base)
    full = support(b.get(observation.key(True)))
    simple = support(c.get(observation.key(False)))
    m = simple if simple.bit_count()==1 and simple&base else base
    return Votes(base,m,m if full==m else base)


def combine(obs,answer,*,fixed,union=False):
    """Fixed means identical prior masks under both possible early replies."""
    if type(answer) is not int or not 1<=answer<=ALL:
        return ALL
    if fixed is not True:
        return answer
    if answer==ALL:
        return obs.agreed
    if (union is True and answer.bit_count()==1 and obs.prefix.bit_count()==2
            and obs.agreed.bit_count()==1):
        return obs.agreed|answer
    return answer


class Observer:
    """Optional passive layer after a validated base, before the next closure."""

    def __init__(self,tables):
        self._tables = tuple(MappingProxyType(dict(t)) for t in tables)
        if len(self._tables)!=3:
            raise ValueError('three tables required')
        self.view = View()
        self._open = None
        self._invalid = False

    @property
    def valid(self):
        return not self._invalid and self.view.valid

    def begin(self,tick,fields,*,complete):
        self._open = self.view.begin(tick,fields,complete=complete)

    def issue(self,answers,*,fixed):
        observations,self._open = self._open,None
        if (not self.valid or observations is None or type(answers) is not tuple
                or type(fixed) is not tuple or len(observations)!=len(answers)
                or len(fixed)!=len(answers) or any(type(v) is not bool for v in fixed)
                or any(type(x) is not int or not 1<=x<=ALL for x in answers)):
            self._invalid = True
            return (ALL,)*(len(observations) if observations else 1)
        return tuple(combine(votes(self._tables,obs),ans,fixed=flag)
                     for obs,ans,flag in zip(observations,answers,fixed,strict=True))

    def close(self,links,status,*,verified):
        if not self.valid or self._open is not None or not self.view.close(
                links,status,verified=verified):
            self._invalid = True
            return False
        return True
