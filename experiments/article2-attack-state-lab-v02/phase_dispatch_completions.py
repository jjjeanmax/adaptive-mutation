"""Passive request candidates for a serial task. No authorization.

A gap in a response code does not erase the observed method or the return.
Bounds apply to a declared finite outcome alphabet only. The unrestricted
arm allows a symbol outside the training alphabet. Only the last 16 actual
observations are eligible for the separate fallback. A fallback is statistical,
not a preservation guarantee for alternative explanations.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_dispatch_language import ALL, _check, _method, extend
from phase_response_context import symbol


class Prediction(NamedTuple):
    raw: int
    fallback: int
    combined: int
    guarded: int


def conservative(mask, trail, method, only_successful_reads):
    if method == 0:
        if len(trail) >= 2 and trail[-1] == (1, 200) and trail[-2] in ((1,401),(1,None)):
            mask |= 9
        if trail and only_successful_reads:
            mask |= 1
    return mask


def alternatives(table, fallback, codes, *, max_states=256, unrestricted=False):
    """Fixed model parameters are shared; cache only immutable predictions."""
    _check(table.collapse and type(max_states) is int and max_states > 0)
    _check(len(codes)==2)
    _check(type(unrestricted) is bool)
    alphabet = tuple(tuple(sorted(set(g))) for g in codes)
    for group in alphabet:
        _check(group and all(type(i) is int and (i == 0 or 100 <= i <= 599) for i in group))

    @lru_cache(maxsize=2048)
    def base(trail):
        if any(s is None for _,s in trail):
            return ALL, ALL
        observations = [symbol(m,s) for m,s in trail]
        phases = []
        for m in (0,1):
            predicted,_ = fallback.predict(observations,m)
            phases.append(ALL if predicted==6 else 1 << predicted)
        return tuple(phases)

    @lru_cache(maxsize=4096)
    def project(sets):
        a,b = 0,0
        if not sets:
            return ALL,ALL
        for seq in sets:
            left,right = table.answers(seq)
            a |= left
            b |= right
            if a==b==ALL:
                break
        return a,b

    class Cursor:
        def __init__(self):
            self.states = frozenset([()])
            self.trail = ()
            self.only_successful_reads = True
            self.suffix = ()
            self.count = 0
            self.pending = None
            self.valid = True
            self._prepare()

        def _prepare(self):
            raw = project(self.states)
            if unrestricted and any(s is None for _,s in self.suffix):
                # Choosing a novel status here makes the key unsupported.
                # Keep every phase until 32 distinct runs follow the gap.
                raw = (ALL,ALL)
            other = base(self.trail)
            pair = []
            for method, (mask, back) in enumerate(zip(raw,other,strict=True)):
                mixed = back if self.states and mask==ALL else mask
                stable = conservative(mixed,self.trail,method,self.only_successful_reads)
                pair.append(Prediction(mask,back,mixed,stable))
            self.pair = tuple(pair)

        def take(self, ordinal, method):
            _check(self.valid)
            self.valid = False
            _method(method)
            _check(self.pending is None and type(ordinal) is int and ordinal == self.count)
            self.pending = method
            self.valid = True
            return self.pair[method]

        def returned(self, ordinal, status):
            _check(self.valid)
            self.valid = False
            m = self.pending
            _check(m is not None and type(ordinal) is int and ordinal == self.count)
            _check(status is None or type(status) is int and (status==0 or 100<=status<=599))
            unseen = alphabet[m] if status is None else (status,)
            options = set()
            for s in self.states:
                options.update(extend(s,m,v,True) for v in unseen)
                if len(options) > max_states:
                    options.clear()
                    break
            self.suffix = extend(self.suffix, m, status, True)
            self.states = frozenset(options)
            self.only_successful_reads &= (m,status)==(0,200)
            self.trail = self.trail[-15:] + ((m,status),)
            self.count += 1
            self.pending = None
            self._prepare()
            self.valid = True

        def retire(self):
            self.valid = False

    return Cursor
