"""Audit singleton decisions on identical observations. No deployed scores.

For each group (t,b,f) and a chance x of returning the target, require
sum bx <= B/20 and sum fx <= F/20. Other outputs need not be correct.
The dual has just two non-negative shadow prices. Solve via supporting
planes using integer arithmetic, returning verifiable rational bounds.
"""
from collections import Counter
from fractions import Fraction


def _corners(planes):
    # Equations a*u+b*v=c. A minimum of the finite envelope is attained
    # at zero, on an axis, or where at least three pieces agree.
    for i, (z, x, y) in enumerate(planes):
        lines = [(1, 0, 0), (0, 1, 0)]
        for h, k, l in planes[:i]:
            lines.append((x-k, y-l, h-z))
        for j, (a, b, c) in enumerate(lines):
            for d, e, f in lines[:j]:
                den = a*e-b*d
                u, v = c*e-b*f, a*f-c*d
                if den and u*den >= 0 and v*den >= 0:
                    if den < 0:
                        den, u, v = -den, -u, -v
                    yield u, v, den


def _minimum(planes):
    best = None
    for u, v, den in _corners(planes):
        cost = max(h*den+x*u+y*v for h,x,y in planes)
        if best is None or cost*best[3] < best[0]*den:
            best = cost, u, v, den
    return best


def ceiling(groups):
    """Integer triples, target first. The ceiling applies to the observed mix."""
    grouped = Counter(tuple(row) for row in groups)
    if not grouped or any(len(row)!=3 or not any(row)
                          or any(type(x) is not int or x<0 for x in row) for row in grouped):
        raise ValueError('nonempty triples of counts required')
    t, b, f = [sum(k[j]*n for k,n in grouped.items()) for j in range(3)]
    # All affine pieces are scaled by 20. The first is a global lower
    # support from rejecting everything. No empty-class division is needed.
    planes = [(0,b,f)]
    while True:
        low,u,v,d = _minimum(planes)
        active = [0,0,0]
        for (i,j,k), m in grouped.items():
            if d*i > u*j+v*k:
                active[0] += m*i
                active[1] += m*j
                active[2] += m*k
        h,x,y = 20*active[0], b-20*active[1], f-20*active[2]
        high = h*d+x*u+y*v
        if low == high:
            break
        if high < low or (h,x,y) in planes:
            raise ArithmeticError('inconsistent support')
        planes.append((h,x,y))
    value = Fraction(high,20*d)
    # Independent check of the upper certificate directly over the groups.
    alpha, beta = Fraction(u,d), Fraction(v,d)
    certified = (alpha*b+beta*f)/20 + sum(
        m*max(0,i-alpha*j-beta*k) for (i,j,k),m in grouped.items())
    if not (certified == value and 0 <= value <= t):
        raise ArithmeticError('certificate failed')
    target = (4*t+4)//5
    return dict(counts=[t,b,f], prices=[str(alpha),str(beta)], bound=str(value),
                deterministic_upper=int(value), goal=target,
                shortfall=max(0,target-int(value)), supports=len(planes),
                expected_80_possible=value*5>=4*t)
