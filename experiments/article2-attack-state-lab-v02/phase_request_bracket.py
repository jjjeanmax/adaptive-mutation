"""Only narrow a set if observed histories support both sides of a step.

Offline fit uses completed training records. At decision time the only new
inputs are a linked task's past, current verb and current service alias.
"""
from collections import defaultdict
from functools import lru_cache
from types import MappingProxyType

from phase_request_return_rank import previous
from phase_request_handler_history import COUNT
from phase_request_conditional_refinement import refine

ARMS = ('base', 'branch', 'own', 'position', 'horizon', 'bracket')


@lru_cache(maxsize=16384)
def context(history, verb, service):
    if (type(verb) is not str or verb not in ('GET','POST') or type(service) is not int
            or service < 0 or len(history) > 48):
        raise ValueError('invalid request')
    current = int(verb == 'POST')
    length, last, different = 1, -1, 0
    for i, (op, mark, code) in enumerate(reversed(history)):
        if (type(op) is not int or op not in (0,1) or type(mark) is not int
                or mark not in (0,1,2) or type(code) is not int or code < 0):
            raise ValueError('invalid past observation')
        if op == current and length == i+1:
            length += 1
        if code // COUNT != service:
            different = 1
        elif last == -1:
            last = mark
    return current, int(length <= len(history)), last, different, length


def position(h, at, verb, service):
    if h.pending:
        return None
    return context(previous(h,at), verb, service)


class Cohort:
    def __init__(self):
        self.by_key = defaultdict(dict)

    def add(self, trial, key, phase, horizon):
        if (type(trial) is not int or trial < 0 or type(phase) is not int
                or not 0 <= phase < 6 or type(horizon) is not int
                or not 1 <= horizon <= 63 or not horizon & (1 << phase)):
            raise ValueError('invalid training target')
        rows = self.by_key[key]
        rows[trial] = rows.get(trial,0) | (1 << phase) | (horizon << 6)

    def summary(self):
        for key, rows in sorted(self.by_key.items()):
            bits = 0
            for value in rows.values():
                bits |= value
            yield key, (len(rows), bits & 63, bits >> 6)


class Bracket:
    def __init__(self, train, validation, own):
        self.own = MappingProxyType(dict(own))
        self.support = {}
        for key in train.keys() & validation.keys():
            n, now, later = train[key]
            m, now2, later2 = validation[key]
            if min(n,m) >= 3:
                self.support[key] = (now | now2, later | later2)
        self.support = MappingProxyType(self.support)

    def evidence(self, key):
        if key is None:
            return 0,0,0
        now, later = self.support.get(key,(0,0))
        if not later:
            return 0,0,0
        side = later
        for n in (key[-1]-1,key[-1]+1):
            if 1 <= n <= 49:
                nxt = self.support.get((*key[:-1],n))
                if not nxt:
                    return now,later,0
                side |= nxt[1]
        return now,later,side

    def answers(self, base, pair, linked, samples):
        """samples contains one (signature, position) per possible own history."""
        choice = refine(base,pair,linked,retain_routine=False)
        if choice == base:
            return (base,)*len(ARMS)
        allow = [True]*4
        seen = False
        for signature, pos in samples:
            seen = True
            support = (self.own.get(signature,0), *self.evidence(pos))
            for i,bits in enumerate(support):
                allow[i] &= choice == bits
        result = [base,choice]
        for ok in allow:
            seen &= ok
            result.append(choice if seen else base)
        return tuple(result)
