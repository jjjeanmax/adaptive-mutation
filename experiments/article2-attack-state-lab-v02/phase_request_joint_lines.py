"""Passive symmetric classification from two bounded histories, without client IDs."""
from functools import lru_cache

from phase_request_two_lines import ALL, SCALE, Alternatives, Joint, apply, describe, merge, tree, winner

WIDTH = len(describe((),'GET',0))
MISSING = (-2,)*WIDTH


def canonical(a,b):
    if a is None and b is None:
        raise ValueError('empty pair')
    a = MISSING if a is None else a
    b = MISSING if b is None else b
    if len(a)!=WIDTH or len(b)!=WIDTH:
        raise ValueError('width')
    return a+b if a<=b else b+a


def credible(rows,cuts):
    """Union over feasible histories. Include every maximum, even for ties."""
    bits = 0
    for row in rows:
        highest = max(row)
        for q,(p,t) in enumerate(zip(row,cuts,strict=True)):
            if p==highest or p>=t:
                bits |= 1<<q
    return bits or ALL


class PairPhase:
    def __init__(self,prior,forest):
        model = Joint(prior['phase'],prior['owner'])
        if len(forest)!=12:
            raise ValueError('tree count')
        trees = tuple(tree(table,6,2*WIDTH) for table in forest)

        @lru_cache(maxsize=32768)
        def predict(key):
            left,right = key[:WIDTH],key[WIDTH:]
            if left==MISSING:
                prev = model.phase(right)
            else:
                w = model.owner(left+right)[1]+model.owner(right+left)[0]
                prev = tuple((x*w+y*(2*SCALE-w))//(2*SCALE)
                             for x,y in zip(model.phase(left),model.phase(right),strict=True))
            values = [f(key) for f in trees]
            new = tuple(sum(col)//len(trees) for col in zip(*values,strict=True))
            return prev,new
        self.predict = predict
        self.tracker = Alternatives()

    def probabilities(self,options):
        return [self.predict(key) for key in {canonical(*pair) for pair in options}]

    def compare(self,options,thresholds):
        if not options:
            return (ALL,)*4
        if (len(thresholds)!=2 or any(len(c)!=6 or
                any(type(t) is not int or not 0<=t<=SCALE for t in c) for c in thresholds)):
            raise ValueError('invalid calibration')
        old,new = zip(*self.probabilities(options),strict=True)
        return tuple(v for rows,cuts in zip((old,new),thresholds,strict=True)
                     for v in (apply(merge(winner(row) for row in rows),81),credible(rows,cuts)))

    def begin(self,at,method,service,thresholds):
        return self.compare(self.tracker.begin(at,method,service),thresholds)
