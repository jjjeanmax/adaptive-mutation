"""Passive two-task conditional inference. Inputs are pairs of past histories.

Neither the location of an input nor an inferred owner is a task label.
All scores are integer millionths. No outcome authorizes a protective action.
"""
from functools import lru_cache

from phase_request_competing import EMPTY, WIDTH, COUNT, TREES, supported
from phase_request_two_lines import SCALE, ALL, tree, winner, merge, apply


def candidates(options, kind):
    if type(kind) is not int or not 0 <= kind < COUNT:
        raise ValueError('invalid class')
    allowed = tuple(int(i==kind) for i in range(COUNT))
    feasible = set()
    for pair in options:
        if len(pair)!=2 or all(x is None for x in pair):
            raise ValueError('invalid candidates')
        for x in pair:
            if x is None:
                continue
            if (not isinstance(x,tuple) or len(x)!=WIDTH or
                    any(type(z) is not int or z < -1 for z in x) or
                    x[WIDTH-5*COUNT:WIDTH-4*COUNT]!=allowed):
                raise ValueError('invalid history')
        feasible.add(tuple(pair))
    return feasible


def unit(values):
    """Fixed rounding, residual on largest component, ties by phase only."""
    s = sum(values)
    if s <= 0 or min(values)<0:
        raise ValueError('invalid weights')
    row = [(v*SCALE+s//2)//s for v in values]
    row[values.index(max(values))] += SCALE-sum(row)
    return tuple(row)


def combine(a,b,w):
    return unit(tuple(x*w+y*(SCALE-w) for x,y in zip(a,b,strict=True)))


class RoutedPair:
    def __init__(self,phase,route):
        if len(phase)!=TREES or len(route)!=TREES:
            raise ValueError('invalid trees')
        f = tuple(tree(t,6,2*WIDTH) for t in phase)
        p = tuple(tree(t,2,2*WIDTH) for t in route)

        @lru_cache(maxsize=16384)
        def conditional(x,y):
            path = x+(EMPTY if y is None else y)
            return unit(tuple(map(sum,zip(*(t(path) for t in f),strict=True))))

        @lru_cache(maxsize=16384)
        def weight(x,y):
            # Two complementary sums. At exactly half a unit, round to even
            # so that swapping pseudonyms still gives an exact complement.
            total = sum(t(x+y)[1]+t(y+x)[0] for t in p)
            v,r = divmod(total,2*TREES)
            return v+int(r>TREES or (r==TREES and v%2))

        self.conditional = conditional
        self.weight = weight

    def scores(self,x,y,kind):
        a,b = (None if i is None or (not kind and not supported(i)) else
               self.conditional(i,j) for i,j in ((x,y),(y,x)))
        if x is None or y is None:
            v = b if x is None else a
            return a,b,v,v,v
        if a is None or b is None:
            return a,b,None,None,None
        w = self.weight(x,y)
        same = combine(a,b,SCALE//2)
        hard = a if 2*w>SCALE else b if 2*w<SCALE else same
        return a,b,combine(a,b,w),hard,same

    def predict(self,options,kind):
        valid = candidates(options,kind)
        if not valid:
            return (0,0,ALL,ALL,ALL),None
        votes = [[] for _ in range(5)]
        unique = None
        for x,y in valid:
            scores = self.scores(x,y,kind)
            for i,v in enumerate(scores):
                if i<2 and (x,y)[i] is None:
                    continue
                votes[i].append(winner(v) if v is not None else (ALL,0))
            if len(valid)==1 and scores[2] is not None:
                unique = scores[2:]
        # 0 is an unavailable branch, never an externally returned phase set.
        return tuple(apply(merge(v),81) if v else 0 for v in votes),unique


def choose(masks,index):
    if (len(masks)!=5 or any(type(m) is not int or not 0<=m<=ALL for m in masks)
            or not all(masks[2:])):
        raise ValueError('invalid phase set')
    if index is None:
        return masks[2]
    if type(index) is not int or index not in (0,1):
        raise ValueError('invalid task')
    return masks[index] or masks[2]
