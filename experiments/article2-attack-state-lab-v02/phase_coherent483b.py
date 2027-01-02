"""An observable dependency between the response and the selected object.

The service observes copies of one binary result and independent stored
fields. One failed delivery is indistinguishable from an unavailable record.
Interpretation as a phase is a separate, deliberately falsifiable hypothesis.
"""
from functools import lru_cache

ROUTINE, REVIEW, UNKNOWN = 1, 8, 63


def check(row, label):
    if type(row) is not tuple or len(row)!=4 or any(type(x) is not int or x not in (0,1)
                                                   for x in row):
        raise ValueError(label)


def pick(a,b,c,d):
    return (a & b) | (c & d)


def project(row,marks):
    """Project the decision on the two feasible versions of one source."""
    return tuple(pick(*(value if flag else old for old,flag in zip(row,marks)))
                 for value in (0,1))


@lru_cache(maxsize=256)
def _features(row,marks):
    # The actual data are binary. A marked field is a copy of the response.
    if len({v for v,flag in zip(row,marks) if flag})>1:
        return None,None,None
    direct = bool(sum(marks))
    current = pick(*row)
    one = any(pick(*(v ^ int(i==j) for j,v in enumerate(row)))!=current
              for i,flag in enumerate(marks) if flag)
    low,high = project(row,marks)
    return direct,one,low!=high


def precompute():
    """All valid inputs. Caller charges lookups and delivery on every job."""
    from itertools import product
    rows = list(product(range(2),repeat=4))
    return {(r,m):_features(r,m) for r in rows for m in rows}


def features(row,marks):
    check(row,'row')
    if marks is None:
        return None,None,None
    check(marks,'source')
    return _features(row,marks)


def phase(influence):
    if influence is None:
        return UNKNOWN
    if type(influence) is not bool:
        raise ValueError('influence')
    return REVIEW if influence else ROUTINE


def retrieve(inbox,address):
    """Consume only entries already offered. Never wait for success or loss."""
    if type(address) is not tuple or len(address)!=3 or any(
            type(x) is not int or x<0 for x in address):
        raise ValueError('address')
    ignored = 0
    received = set()
    for key,marks in inbox:
        if key!=address or type(key) is not tuple or any(type(k) is not int for k in key):
            ignored += 1
            continue
        check(marks,'marks')
        received.add(marks)
    return (next(iter(received)) if len(received)==1 else None),ignored


def score(features,method,prior):
    if method=='prefix':
        return prior
    if method=='guard':
        dep = phase(features[2])
        return dep if dep==prior else dep|prior
    return phase(features[('copy','single','joint').index(method)])
