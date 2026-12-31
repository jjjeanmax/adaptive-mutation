"""Passive mixed estimates after joining an in-progress serial operation.

Enrollment is trusted and generation-specific. Past calls may be missing only
before the supplied suffix. Later lost codes must have a method and a return.
This does not treat an interrupted observation as a fresh operation.
"""
from functools import lru_cache

from phase_dispatch_automaton import CoverLanguage, Fallback
from phase_dispatch_language import ALL, _check, _method
from phase_response_context import symbol


class OpenLanguage(CoverLanguage):
    def __init__(self,table):
        super().__init__(table)
        reached=set(self.begin)
        pending=list(reached)
        while pending:
            state=pending.pop()
            for method in (0,1):
                for code in (*self.codes[method],None):
                    nxt=self.step(state,(method,code))
                    if nxt not in reached:
                        reached.add(nxt)
                        pending.append(nxt)
        self.any_start=frozenset(reached)
        self.after=lru_cache(maxsize=4096)(self._after)

    def _after(self,states,m,status):
        return self.advance(states,m,status)


class OpenFallback(Fallback):
    def __init__(self,model):
        super().__init__(model)
        # A previous call sequence can have any length, including zero.
        # Missing edges contribute the current node's outcome, as does a
        # prefix that actually ends here. The trie is built parent first.
        any_prefix=list(self._outcomes)
        for node in range(len(any_prefix)-1,-1,-1):
            for token,child in self._children[node].items():
                if 4<=token<12:
                    any_prefix[node] |= any_prefix[child]
        self._past=tuple(any_prefix)
        self._walk=lru_cache(maxsize=8192)(self._all)
        self.resumed=lru_cache(maxsize=4096)(self._resumed)

    def _all(self,node,suffix):
        if not suffix:
            return self._past[node]
        result=0
        for code in suffix[0]:
            child=self._children[node].get(code)
            result |= self._outcomes[node] if child is None else self._walk(child,suffix[1:])
            if result==ALL:
                break
        return result

    def _resumed(self,trail):
        if len(trail)<2:
            return ALL,ALL
        if len(trail)>=16:
            return self.answers(trail[-16:])
        seq=tuple(tuple(range(4+4*m,8+4*m)) if c is None else (symbol(m,c),)
                  for m,c in reversed(trail))
        return self._walk(0,seq),self._walk(1,seq)


class Resumed:
    """One immutable model. Prefix data belongs to the calling adapter."""
    def __init__(self,primary,fallback):
        self.primary=primary
        self.fallback=fallback
        self._answers=lru_cache(maxsize=4096)(self._project)

    def _project(self,trail):
        states=self.primary.any_start
        for method,status in trail:
            states=self.primary.after(states,method,status)
        parts=self.primary.parts(states)
        other=self.fallback.resumed(trail[-16:])
        return tuple(v | (other[i] if missing else 0)
                     for i,(v,missing) in enumerate(parts))

    def predict(self,trail,method,*,bound):
        _check(type(bound) is bool)
        if not bound:
            return ALL
        _method(method)
        _check(type(trail) is tuple)
        # Validate before key lookup: bool and int have overlapping hashes.
        for pair in trail:
            _check(type(pair) is tuple and len(pair)==2)
            m,s=pair
            _method(m)
            _check(s is None or type(s) is int and (s==0 or 100<=s<=599))
        return self._answers(trail)[method]
