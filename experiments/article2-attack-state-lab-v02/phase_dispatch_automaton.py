"""Passive prefix estimation with possible missing response codes.

The two engines are projections of different models. Fallback is used only
when the primary union is uninformative. It is not proof of intent or a
logical intersection. The adapter supplies a bound, ordered task from start.
"""
from functools import lru_cache

from phase_dispatch_language import ALL, DEPTH, _check, _method
from phase_dispatch_completions import conservative
from phase_response_context import LENGTHS, symbol


class Language:
    """Anchored prefix and failure transitions for maximum-length suffixes."""
    def __init__(self, table):
        _check(table.collapse)
        self._table = table
        short = {()}
        suffix = {()}
        codes = [set(), set()]
        for seq, method in table.rows:
            _check(len(seq)<=DEPTH and all(a!=b for a,b in zip(seq,seq[1:])))
            for m,s in seq:
                codes[m].add(s)
            index = short if len(seq)<DEPTH else suffix
            index.update(seq[:i] for i in range(1,len(seq)+1))
        self._suffix = suffix
        self._short = short
        self.codes = tuple(frozenset(v) for v in codes)
        self.bound = (1+len(short)) * len(suffix) * (sum(map(len,codes))+3)
        self.begin = frozenset({((),(),None)})
        self.step = lru_cache(maxsize=16384)(self._step)
        self.project = lru_cache(maxsize=4096)(self._project)

    def _step(self, state, pair):
        start, tail, prev = state
        if prev==pair:
            return state
        new = start + (pair,) if start is not None else None
        if new not in self._short:
            new = None
        tail = tail + (pair,)
        while tail not in self._suffix:
            tail = tail[1:]
        return new, tail, pair

    def advance(self, states, m, status):
        _method(m)
        _check(status is None or type(status) is int and (status==0 or 100<=status<=599))
        # One extra symbol represents all statuses absent from all supported
        # keys for this method. After such a symbol both matches are empty.
        codes = self.codes[m]
        tokens = (*codes,None) if status is None else (status if status in codes else None,)
        return frozenset(self.step(state,(m,v)) for state in states for v in tokens)

    def _project(self, states):
        left = right = 0
        for start, tail, _ in states:
            key = tail if len(tail)==DEPTH else start
            if key is None:
                return ALL, ALL
            a,b = self._table.answers(key)
            left |= a
            right |= b
        return left,right


class Fallback:
    """Compile the 316C suffix model, grouping missing replies by category.

    A missing edge ends the path with the last supported prediction. The
    result is the union across completions, not the most frequent prediction.
    """
    def __init__(self, model):
        children = [{},{}]
        outcomes = [ALL,ALL]
        for raw in model._data:
            if raw[0] not in (0,1) or len(raw)>1+max(LENGTHS):
                continue
            node=raw[0]
            for letter in reversed(raw[1:]):
                if letter not in children[node]:
                    children[node][letter]=len(children)
                    children.append({})
                    outcomes.append(outcomes[node])
                node = children[node][letter]
        # Calls may be scored once two symbols are present even if only
        # the length-one prior is supported. Materialize all such leaves.
        for depth in (0,1):
            for node in ((0,1) if depth==0 else [i for c in children[:2] for i in c.values()]):
                for code in range(4,12):
                    if code not in children[node]:
                        children[node][code]=len(children)
                        children.append({})
                        outcomes.append(ALL)
        # Populate shallow to deep. Missing intermediate levels are
        # accounted for by the original stopping rule in model.predict().
        def visit(node, method, rev):
            history = rev[::-1]
            if len(history)>=2:
                guess,_=model.predict(history,method)
                outcomes[node]=ALL if guess==6 else 1<<guess
            for letter,nxt in children[node].items():
                visit(nxt,method,rev+bytes([letter]))
        for m in (0,1):
            visit(m,m,b'')
        self.size=len(children)
        self._children,self._outcomes=children,outcomes
        self._resolve=lru_cache(maxsize=8192)(self._union)
        self.answers=lru_cache(maxsize=4096)(self._answers)

    def _union(self, node, suffix):
        if not suffix:
            return self._outcomes[node]
        total=0
        for code in suffix[0]:
            child=self._children[node].get(code)
            # All first and second observed symbols have explicit branches.
            if child is None:
                total |= self._outcomes[node]
            else:
                total |= self._resolve(child,suffix[1:])
            if total==ALL:
                break
        return total

    def _answers(self, trail):
        if len(trail)<2:
            return ALL,ALL
        suffix=tuple(tuple(range(4+4*m,8+4*m)) if c is None else (symbol(m,c),)
                     for m,c in reversed(trail[-16:]))
        return self._resolve(0,suffix), self._resolve(1,suffix)


class Observer:
    """One generation. Unknown source or incomplete method stream must abort."""
    def __init__(self, primary, fallback):
        self.primary = primary
        self.fallback = fallback
        self.states = primary.begin
        self.trail = ()
        self.pending = None
        self.ordinal = 0
        self.valid = True
        self.repeated = True
        self._prepare()

    def _prepare(self):
        raw = self.primary.project(self.states)
        other = self.fallback.answers(self.trail)
        missing = any(s is None for m,s in self.trail)
        results = []
        for m,(a,b) in enumerate(zip(raw,other,strict=True)):
            simple = a if a != ALL or missing else b
            full = a if a != ALL else b
            results.append((a,simple,full,conservative(full,self.trail,m,self.repeated)))
        self._pair = tuple(results)

    def take(self, ordinal, method):
        _check(self.valid)
        self.valid = False
        _check(type(ordinal) is int and ordinal == self.ordinal and self.pending is None)
        _method(method)
        self.pending=method
        self.valid=True
        return self._pair[method]

    def returned(self, ordinal, status):
        _check(self.valid)
        self.valid=False
        _check(type(ordinal) is int and ordinal==self.ordinal and self.pending is not None)
        m=self.pending
        self.states=self.primary.advance(self.states,m,status)
        self.repeated &= (m,status)==(0,200)
        self.trail=self.trail[-15:]+((m,status),)
        self._prepare()
        self.pending=None
        self.ordinal+=1
        self.valid=True

    def retire(self):
        self.valid=False


class CoverLanguage(Language):
    """Keep supported candidates even when a different prefix needs fallback."""
    def __init__(self,table):
        super().__init__(table)
        self.parts=lru_cache(maxsize=4096)(self._parts)

    def _parts(self,states):
        known=[0,0]
        missing=[False,False]
        for start,tail,_ in states:
            key=tail if len(tail)==DEPTH else start
            pair=(ALL,ALL) if key is None else self._table.answers(key)
            for m,mask in enumerate(pair):
                if mask==ALL:
                    missing[m]=True
                else:
                    known[m] |= mask
        return tuple(zip(known,missing))


class CoverObserver(Observer):
    """Over-approximate the union of complete mixed answers without labels.

    A supported branch contributes its own mask. If some branch requires
    fallback, include fallback across all branches, including supported ones.
    No claim about the correctness of a complete answer follows from coverage.
    """
    def __init__(self,primary,fallback):
        self.may_repeat=True
        super().__init__(primary,fallback)

    def _prepare(self):
        parts=self.primary.parts(self.states)
        other=self.fallback.answers(self.trail)
        reopening=(len(self.trail)>=2 and self.trail[-2] in ((1,401),(1,None))
                   and self.trail[-1] in ((1,200),(1,None)))
        pair=[]
        for m,(known,needed) in enumerate(parts):
            mask=known | (other[m] if needed else 0)
            guarded=mask
            if m==0 and self.trail:
                if self.may_repeat:
                    guarded |= 1
                if reopening:
                    guarded |= 9
            pair.append((mask,guarded))
        self._pair=tuple(pair)

    def returned(self,ordinal,status):
        self.may_repeat &= self.pending==0 and (status is None or status==200)
        super().returned(ordinal,status)
