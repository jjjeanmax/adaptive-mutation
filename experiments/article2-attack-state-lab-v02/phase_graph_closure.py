"""Exact closure of an operation graph under missing completion codes.

A code which has no edge from the current state triggers fallback even if
the same operation has other supported codes. Merge only equal sets of vertices.
"""
from functools import lru_cache

from phase_request_graph402 import START, _check_code


class Closure:
    def __init__(self, training):
        graph = training.freeze()
        codes = {}
        for _, op, status in training.vertices:
            codes.setdefault(op,set()).add(status)
        choices = {}
        for op, known in codes.items():
            rest = next((v for v in (0,*range(100,600)) if v not in known),None)
            choices[op] = tuple(sorted(known)) + (() if rest is None else (rest,))

        @lru_cache(maxsize=4096)
        def issue(states, op):
            if not states:
                raise ValueError('empty hypothesis set')
            pending = set()
            phases = 0
            for state in states:
                m, dest = graph.predict(state,op)
                phases |= m
                pending.add(dest)
            return phases, frozenset(pending)

        @lru_cache(maxsize=4096)
        def finish(destinations, op, status):
            _check_code(status)
            group = choices.get(op,(0,)) if status is None else (status,)
            return frozenset(graph.finish(dest,op,code)[0]
                             for dest in destinations for code in group)

        self.issue = issue
        self.finish = finish
        self.initial = frozenset((START,))


def stable(base, narrowed):
    """Refuse the sole routine answer if external observation was possible."""
    if any(type(x) is not int or not 1<=x<=63 for x in (base,narrowed)) or base & narrowed != narrowed:
        raise ValueError('invalid refinement')
    return base if narrowed==1 and base & 2 else narrowed
