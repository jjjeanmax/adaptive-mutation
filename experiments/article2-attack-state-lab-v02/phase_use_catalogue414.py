"""Passive use estimates for a closed, finite catalogue of local bit functions.

Only the application may certify a constant mechanism per public header.
The observer cannot prove the property by sampling or even by exhaustively
inspecting values when two mechanisms can return an identical value.
"""
from itertools import product

ALL = 63
ROWS = tuple(product((0,1), repeat=6))
HEADERS = tuple(product((0,1), repeat=4))


def _value(x):
    # Keep booleans, integers, byte strings and pairs distinct.
    if type(x) not in (int,bool,tuple,bytes):
        raise ValueError('unsupported result')
    if type(x) is tuple and (len(x)!=2 or any(type(i) is not int for i in x)):
        raise ValueError('invalid pair')
    return type(x),x


def reference(x):
    """Observable outputs in the six local reference workflows."""
    return ((sum(x[:3]) in (0,3)), x[:2], bool(x[3] or not x[2]), x[1:5:3],
            x[5]+2*x[0], bytes(x[i] for i in (4,5,6,7)))


def _index():
    return tuple(tuple(tuple(map(_value,reference(row+h))) for row in ROWS)
                 for h in HEADERS)


LIBRARY = _index()


def compile_use(transform):
    """Compute (one mechanism per header, arbitrary switching) possibilities.

    A differing result refutes a fixed mechanism. Without the constancy
    contract it only refutes that mechanism for that input. An uncovered
    input makes the catalogue insufficient, so fail wide for this header.
    """
    exact, varying = [], []
    for h, outputs in zip(HEADERS,LIBRARY,strict=True):
        common, possible = ALL, 0
        for row, choices in zip(ROWS,outputs,strict=True):
            value = _value(transform(row+h))
            candidates = sum(1<<j for j,z in enumerate(choices) if z==value)
            common &= candidates
            possible |= candidates or ALL
        exact.append(common or ALL)
        varying.append(possible)
    return Use(tuple(exact),tuple(varying))


class Use:
    def __init__(self,exact,varying):
        if any(type(x) is not tuple or len(x)!=16 or
               any(type(m) is not int or not 1<=m<=ALL for m in x)
               for x in (exact,varying)):
            raise ValueError('complete catalogue required')
        def merge(values,known,header):
            out = 0
            for i,mask in enumerate(values):
                if not (i^header)&known:
                    out |= mask
            return out
        self._tables = tuple(tuple(tuple(merge(values,k,h) for h in range(16))
                                   for k in range(16)) for values in (varying,exact))

    def predict(self,known,header,*,constant=False):
        if (type(constant) is not bool or type(known) is not int or type(header) is not int
                or not 0<=known<16 or not 0<=header<16):
            raise ValueError('four-bit mask, header and explicit contract required')
        return self._tables[constant][known][header]


def with_routine(mechanisms):
    if type(mechanisms) is not int or not 1<=mechanisms<=ALL:
        raise ValueError('invalid mechanism set')
    return mechanisms | 1
