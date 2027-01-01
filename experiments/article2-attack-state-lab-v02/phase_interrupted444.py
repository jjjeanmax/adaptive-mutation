"""Preserve missing operations as slots, without feeding later labels back in.

Assumes a complete stream of ordered returns on one serial line. All
registration/return attribution supplied by the caller must be trusted.
"""
from functools import lru_cache
from itertools import product

from phase_request_graph402 import ALL, OPS, _check_op, _check_code


UNKNOWN = tuple((op,None,notice) for op in sorted(OPS) for notice in (False,True))


def observed(op, status, notice):
    _check_op(op)
    _check_code(status)
    if type(notice) is not bool:
        raise ValueError('bad retirement flag')
    return (op,status,notice)


class Interrupted:
    def __init__(self, base):
        self.base = base

        @lru_cache(maxsize=16384)
        def resolve(slots, op):
            result = 0
            for completion in product(*slots):
                past = tuple((o,s) for o,s,_ in completion)
                flag = bool(completion) and completion[-1][-1]
                result |= base.answer(past,op,flag)
                if result==ALL:
                    break
            return result
        self.resolve = resolve

    def cursor(self):
        return Stream(self)


class Stream:
    def __init__(self, model):
        self.model = model
        self.count = 0
        self.full = self.narrow = self.plain = self.contiguous = ()
        self.damage = 0

    def finish(self, number, item=None, candidates=None):
        if type(number) is not int or number!=self.count:
            raise ValueError('lost or repeated return, history no longer usable')
        if item is not None:
            if candidates is not None:
                raise ValueError('choose one source')
            full = narrow = (observed(*item),)
            self.plain = self.plain[-2:]+(full,)
            self.contiguous = self.contiguous[-2:]+(full,)
            self.damage = max(0,self.damage-1)
        else:
            full = UNKNOWN
            narrow = (tuple(dict.fromkeys(observed(*x) for x in candidates))
                      if candidates is not None else full)
            if not narrow:
                raise ValueError('inconsistent empty interval')
            self.contiguous = ()
            self.damage = 3
        self.full = self.full[-2:]+(full,)
        self.narrow = self.narrow[-2:]+(narrow,)
        self.count += 1

    def proposals(self, op):
        _check_op(op)
        resolve = self.model.resolve
        plain = resolve(self.plain,op)
        if not self.damage:
            return (plain,)*6
        complete = resolve(self.full,op)
        return (plain, plain | complete, complete, resolve(self.contiguous,op),
                ALL, resolve(self.narrow,op))
