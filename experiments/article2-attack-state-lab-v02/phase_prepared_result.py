"""Shadow indicator for the result of two prepared arithmetic stages.

The adapter must bind the immutable expressions to the executed work.
This cannot infer an incident from a legitimate use of the same output.
No evaluation of source code and no external action.
"""
from typing import NamedTuple

ALL = 63
COST, IDENTIFIERS, QUANTITIES = 1, 8, 32
KINDS = (COST, IDENTIFIERS, QUANTITIES)
BUDGET_NS = 250_000_000
PROBES = ((1,1,1),(6,2,3))
FEATURES = ('operands','probes','exact','separating')
UNKNOWN = (ALL,)*len(FEATURES)


class Scope(NamedTuple):
    task: int
    generation: int
    document: int
    version: int
    recipient: int
    revision: int


class Program(NamedTuple):
    scope: Scope
    order: int
    transforms: tuple
    reduction: object


class Ready(NamedTuple):
    program: Program
    observed: int
    expires: int
    predictions: tuple


def _positive(v):
    return type(v) is int and v > 0


def _valid(p):
    return (type(p) is Program and len(p)==4 and type(p.scope) is Scope
            and len(p.scope)==6 and all(map(_positive,p.scope))
            and type(p.order) is int and p.order in KINDS
            and type(p.transforms) is tuple and len(p.transforms)==3)


def _node(e,depth):
    if depth > 7:
        raise ValueError('depth')
    if type(e) is str and e in ('x','y','z'):
        return
    if (type(e) is not tuple or len(e)!=3 or type(e[0]) is not str
            or e[0] not in ('+','-','*')):
        raise ValueError('expression')
    _node(e[1],depth+1)
    _node(e[2],depth+1)


def _apply(expr, env, op):
    if type(expr) is str:
        return env[expr]
    k,a,b = expr
    return op(k,_apply(a,env,op),_apply(b,env,op))


def _chain(p, env, op):
    inner = {name:_apply(expr,env,op) for name,expr in zip('xyz',p.transforms)}
    return _apply(p.reduction,inner,op)


def _arith(k,a,b):
    if k=='+':
        return a+b
    if k=='-':
        return a-b
    return a*b


def _poly(k,a,b):
    if k=='*':
        out = {}
        for u,i in a.items():
            for v,j in b.items():
                m = ''.join(sorted(u+v))
                if len(m)>2:
                    raise ValueError('degree')
                out[m] = out.get(m,0)+i*j
    else:
        out = dict(a)
        for m,j in b.items():
            out[m] = _arith(k,out.get(m,0),j)
    return {m:i for m,i in out.items() if i}


def _exact(p):
    value = _chain(p,{x:{x:1} for x in 'xyz'},_poly)
    for k,m in zip(KINDS,('yz','x','y')):
        if value=={m:1}:
            return k
    return ALL


def _syntax(p):
    mask = _chain(p,dict(x=1,y=2,z=4),lambda _,a,b:a|b)
    return {6:COST,1:IDENTIFIERS,2:QUANTITIES}.get(mask,ALL)


def _probes(p,points):
    responses = tuple(_chain(p,dict(zip('xyz',r)),_arith) for r in points)
    matches = [k for k in KINDS if responses==tuple(
        y*z if k==COST else x if k==IDENTIFIERS else y for x,y,z in points)]
    return matches[0] if len(matches)==1 else ALL


def prepare(program, observed, expires):
    """Call at registration. Unsupported programs and missing receipts stay unknown."""
    if not (_valid(program) and _positive(observed) and _positive(expires) and observed<expires):
        return None
    try:
        for e in (*program.transforms,program.reduction):
            _node(e,0)
        return Ready(program,observed,expires,(
            _syntax(program),_probes(program,PROBES),_exact(program),_probes(program,((2,3,5),))))
    except ValueError:
        return None


def current(ready, actual, invoked, now):
    """Use only the trusted in-process object returned by prepare, never a client forecast."""
    if (type(ready) is not Ready or len(ready)!=4 or not _valid(actual) or not _positive(invoked)
            or not _positive(ready.observed) or not _positive(ready.expires)
            or not _positive(now) or not ready.observed < invoked <= now < ready.expires
            or now-invoked>=BUDGET_NS):
        return UNKNOWN
    # Compare both programs as well as their handles. Only immutable tuples are admitted.
    if actual is not ready.program:
        try:
            for e in (*actual.transforms,actual.reduction):
                _node(e,0)
        except ValueError:
            return UNKNOWN
        if actual!=ready.program:
            return UNKNOWN
    return ready.predictions


def conditional(order,kind):
    """Restricted classroom hypothesis. An unmodelled cost mismatch stays open."""
    if type(kind) is not int or type(order) is not int or kind not in KINDS or order not in KINDS:
        return ALL
    if order==kind:
        return COST
    return kind if kind!=COST else ALL


def cautious(kind):
    """Only for the stipulated three-purpose family with an execution commitment."""
    return COST|kind if type(kind) is int and kind in KINDS else ALL


def restrict_by_kind(order,kind):
    """Direct control for the same information. Not permission to access real resources."""
    return type(order) is int and type(kind) is int and kind in KINDS and order in KINDS and kind!=order
