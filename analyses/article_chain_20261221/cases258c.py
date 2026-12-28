"""Ordinary two-line arithmetic fixtures. No security labels."""
from itertools import product
from random import Random
import json

import control258 as b
from control258 import p, HERE, check
from capture258 import a
from phase_request_linear_use import WIDTH


def cases():
    model = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    rng = Random(258)
    seen = 0
    for count,n,first in product(b.LENGTHS,b.LENGTHS,(0,1)):
        for second,j,prior,_,_ in b.replay(model,count,n,first,True,'clean'):
            order = list(range(WIDTH))
            rng.shuffle(order)
            variants = [0,1,2]
            rng.shuffle(variants)
            seen += 1
            groups = tuple(1+(u not in order[:6]) for u in range(WIDTH))
            source = (rng.randrange(1,1000),)*WIDTH
            line = first ^ second
            key = (1,line+1,count,seen,1,n,line+1)
            yield key,prior,groups,source,tuple(order),tuple(variants)
    check(seen==4844)


def prepare(order,action):
    # Compile a numeric operation. The later verifier sees only its I/O.
    left,right = order[:6],order[6:]
    if action==0:
        return lambda x: sum(x)
    if action==1:
        return lambda x: 3*sum(x[j] for j in left)-sum(x[j] for j in right)
    check(action==2)
    return lambda x: sum(x)+2*(x[left[0]]-x[left[1]])
