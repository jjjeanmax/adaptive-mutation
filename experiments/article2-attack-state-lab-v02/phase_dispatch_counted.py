"""Passive length-constrained history. A count alone never binds a job.

The adapter must attest a common serial generation, an atomic completed-call
count at this decision and a gap-free suffix with known request methods. No
such assumption is inferred from silence, role labels or packet sequence.
"""
from functools import lru_cache
from phase_dispatch_resume import OpenLanguage, OpenFallback, Resumed
from phase_dispatch_language import ALL, _check, _method
from phase_response_context import symbol


class CountedLanguage(OpenLanguage):
    def __init__(self,table):
        super().__init__(table)
        # Repeated identical symbols leave the state unchanged. Every
        # nonempty history can thus be lengthened to any greater length.
        groups=[self.begin]
        while True:
            states=self.advance(groups[-1],0,None) | self.advance(groups[-1],1,None)
            if states==groups[-1]:
                break
            if len(groups)>1:
                _check(groups[-1]<=states)
            groups.append(states)
        self.counted=tuple(groups)


class CountedFallback(OpenFallback):
    def answers_at(self,trail,total):
        if total<2:
            return ALL,ALL
        if len(trail)>=16 or total==len(trail):
            return self.answers(trail[-16:])
        known=tuple(tuple(range(4+4*m,8+4*m)) if c is None else (symbol(m,c),)
                    for m,c in reversed(trail))
        suffix=known+(tuple(range(4,12)),)*(min(16,total)-len(trail))
        return self._resolve(0,suffix),self._resolve(1,suffix)


class Counted(Resumed):
    """Compare a completeness check with conditioning on the exact count."""
    def __init__(self,primary,fallback):
        super().__init__(primary,fallback)
        self._fixed=lru_cache(maxsize=8192)(self._at)

    def _at(self,trail,hidden):
        states=self.primary.counted[min(hidden,len(self.primary.counted)-1)]
        for m,status in trail:
            states=self.primary.after(states,m,status)
        components=self.primary.parts(states)
        other=self.fallback.answers_at(trail,hidden+len(trail))
        return tuple(v | (other[i] if missing else 0)
                     for i,(v,missing) in enumerate(components))

    def compare(self,trail,method,completed,*,bound):
        wide=self.predict(trail,method,bound=bound)
        if not bound:
            return ALL,ALL
        if completed is None:
            return wide,wide
        _check(type(completed) is int and completed>=0)
        if completed<len(trail):
            return ALL,ALL
        # Both sets of states stabilize. Never iterate to a supplied count.
        hidden=min(completed-len(trail),max(16,len(self.primary.counted)-1))
        value=self._fixed(trail,hidden)[method]
        _check(value|wide==wide)
        return (value if not hidden else wide),value
