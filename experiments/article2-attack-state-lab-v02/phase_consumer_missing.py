"""Passive analysis of the unavoidable effect of a catalogue lookup.

Two local consumers share a fixed catalogue generation. One uses the class of
a code to fill a missing procurement rule, one extends an adjacency map.
They apply the result iff the corresponding key is absent. The snapshot
must cover all other writers until the current trigger is committed.
"""
from typing import NamedTuple


class View(NamedTuple):
    key: tuple[int,int,int]   # implementation, snapshot generation, work id
    candidates: tuple[int,...]
    classes: frozenset[int] | None
    links: frozenset[int] | None


class Summary(NamedTuple):
    key: tuple[int,int,int] | None
    outcomes: int   # bit (1 << k), k = 0,1,2,3 for none, procurement, edge, both


ALL = 15
UNKNOWN = Summary(None,ALL)


def positive(x):
    return type(x) is int and x>0


def valid_key(key):
    return type(key) is tuple and len(key)==3 and all(positive(x) for x in key)


def clean(s):
    return s is None or (type(s) is frozenset and all(positive(x) for x in s))


def infer(v):
    if (type(v) is not View or not valid_key(v.key) or type(v.candidates) is not tuple
            or not v.candidates or not all(positive(x) for x in v.candidates)
            or not clean(v.classes) or not clean(v.links)):
        return UNKNOWN
    possible=0
    for code in v.candidates:
        group=(code-1)//4+1
        left = (0,1) if v.classes is None else (int(group not in v.classes),)
        right = (0,2) if v.links is None else (2*int(code not in v.links),)
        for a in left:
            for b in right:
                possible |= 1 << (a+b)
    return Summary(v.key,possible)


def bind(estimate,key):
    if (type(estimate) is Summary and valid_key(estimate.key) and valid_key(key)
            and estimate.key==key and type(estimate.outcomes) is int and 0<estimate.outcomes<=ALL):
        return estimate.outcomes
    return ALL
