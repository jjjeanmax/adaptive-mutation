"""One independently replaceable warning per registered task generation.

A negative warning means no active advice. It never asserts a phase.
"""
from phase_projection462 import Prior

METHODS = ('hold','request','parent','terminal')
CHANNELS = ('full','missing','late','wrong')


def warning(retained,prefix):
    state = Prior(retained)
    for op,code in prefix:
        state.begin(op)
        state.finish(code)
    return state.prepare()


class Advice:
    def __init__(self,generation,flags,method):
        if method not in METHODS or type(generation) is not int:
            raise ValueError('bad advice identity')
        if type(flags) is not tuple or len(flags)!=3 or any(type(v) is not bool for v in flags):
            raise ValueError('three flags required')
        self.key = generation
        self.method = method
        self.flags = flags

    def apply(self,key,event):
        if event not in ('request','parent','terminal'):
            raise ValueError('invalid lifecycle notice')
        if type(key) is not int or key!=self.key or not any(self.flags):
            return False
        if self.method!='hold' and (event=='terminal' or event==self.method):
            self.flags = (False,)*3
            return True
        return False

    def read(self,key):
        return self.flags if type(key) is int and key==self.key else (False,)*3
