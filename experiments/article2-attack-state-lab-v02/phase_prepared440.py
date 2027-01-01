"""Passive proposals before dispatch, on serial, trusted task histories.

No inference from ending a job. Complete ordered operation headers and one
return per call are required. No reuse after event loss or invalid input.
"""
from functools import lru_cache

from phase_request_graph402 import ALL, _check_op, _check_code
from phase_short_memory424 import ShortMemory

OPS = 'GDCRXOHJ'


class Branches:
    """Precompute all eight continuations, without sampling a future request."""
    def __init__(self, model):
        if type(model) is not ShortMemory or model.depth != 3:
            raise ValueError('need frozen depth-three model')

        @lru_cache(maxsize=16384)
        def prepare(history):
            return tuple(model.table.get((history,op),ALL) for op in OPS)
        self.prepare = prepare

    def stream(self):
        return Stream(self.prepare)


class Stream:
    def __init__(self, prepare):
        self.prepare = prepare
        self.generation = 0
        self.history = ()
        self.answers = prepare(())
        self.pending = None

    def issue(self, generation, op):
        _check_op(op)
        if (type(generation) is not int or self.generation != generation
                or self.pending is not None):
            raise ValueError('invalid or overlapping call')
        self.pending = op
        return self.answers[OPS.index(op)]

    def finish(self, generation, status):
        _check_code(status)
        if (type(generation) is not int or self.generation != generation
                or self.pending is None):
            raise ValueError('stale or absent completion')
        self.history = self.history[-2:] + ((self.pending,status),)
        self.answers = self.prepare(self.history)
        self.pending = None
        self.generation += 1


class Alternatives:
    """Model every association, keyed only by observed prefixes.

    The replay can associate a previous return with a known outstanding
    request. Without a trusted binding, any one alternative may be wrong.
    Outstanding codes are retained exclusively for matching the reference
    at return, never queried by prepare().
    """
    def __init__(self, branches):
        self.prepare = branches.prepare
        self.states = (((),(),None,None),)
        self.generation = 0
        self.pending = None

    def issue(self,op):
        _check_op(op)
        if self.pending is not None:
            raise ValueError('missing registration')
        index = OPS.index(op)
        self.pending = op
        self.generation += 1
        return tuple(tuple(0 if state[2+j] else self.prepare(state[j])[index]
                           for j in (0,1)) for state in self.states)

    def registered(self,code,hide):
        if self.pending is None or type(hide) is not bool:
            raise ValueError('missing issue or visibility')
        _check_code(code)
        if code is None:
            raise ValueError('incomplete reference')
        slot = (self.pending,code,hide)
        dest,edges = {},[]
        for n,state in enumerate(self.states):
            for j in (0,1):
                if state[2+j] is None:
                    v = list(state)
                    v[2+j] = slot
                    edges.append((n,j,dest.setdefault(tuple(v),len(dest))))
        self.pending = None
        self._commit(dest)
        return edges

    def returned(self,j,code):
        if self.pending is not None or type(j) is not int or j not in (0,1):
            raise ValueError('missing registration or invalid line')
        _check_code(code)
        dest,edges = {},[]
        for n,state in enumerate(self.states):
            slot = state[2+j]
            if slot is not None and slot[1]==code:
                v = list(state)
                v[j] = v[j][-2:]+((slot[0],None if slot[2] else code),)
                v[2+j] = None
                edges.append((n,j,dest.setdefault(tuple(v),len(dest))))
        self._commit(dest)
        return edges

    def _commit(self,states):
        if not states or len(states)>65536:
            raise ValueError('inconsistent or excessive state space')
        self.states = tuple(states)
