"""Passive diagnostic of the information retained about one finite record.

Both component projections must be complete, deterministic and bound to the same
source key in a trusted snapshot. No inference of permission or malicious intent.
"""
from typing import NamedTuple


class Program(NamedTuple):
    scope: tuple
    revision: int
    category: tuple
    group: tuple
    prior: tuple | None
    current: tuple | None


class Decision(NamedTuple):
    retained: str | None
    possible: tuple
    automatic_defender_action_authorized: bool = False


UNKNOWN = Decision(None, ('q0','q1','q2','q3','q4','q5'))
BINS = {'summary':Decision('summary', UNKNOWN.possible),
        'map':Decision('map', ('q0','q3')),
        'record':Decision('record', ('q0','q5'))}


def canonical(values):
    """Same vector iff the two finite partitions coincide up to renaming."""
    names = {}
    return tuple(names.setdefault(x,len(names)) for x in values)


def valid(p, *, allow_missing=False):
    if (type(p) is not Program or type(p.scope) is not tuple or len(p.scope)!=3
            or any(type(x) is not int or x<0 for x in p.scope)
            or type(p.revision) is not int or p.revision<1 or type(p.group) is not tuple):
        return False
    n=len(p.group)
    if not 3 <= n <= 4096:
        return False
    fields=(p.category,p.group,p.current)
    if p.prior is not None or not allow_missing:
        fields += (p.prior,)
    if any(type(x) is not tuple or len(x)!=n or any(type(v) is not int for v in x)
           for x in fields):
        return False
    return (1 < len(set(p.category)) < len(set(p.group)) < n
            and canonical(zip(p.category,p.group))==canonical(p.group))


def classify(p, current_only=False):
    """Classification refers to equality of released records on the full domain."""
    if type(current_only) is not bool or not valid(p,allow_missing=current_only):
        return UNKNOWN
    vec = canonical(p.current if current_only else zip(p.prior,p.current))
    if vec==tuple(range(len(vec))):
        return BINS['record']
    if vec==canonical(p.group):
        return BINS['map']
    if vec==canonical(p.category):
        return BINS['summary']
    return UNKNOWN


class Prepared:
    """One local ready object for an immutable program; no future row IDs."""
    __slots__=('_bound','_decision')

    def __init__(self, p):
        self._bound = p
        self._decision = classify(p)

    def use(self, instance, revision):
        if (type(instance) is Program and instance is self._bound
                and type(revision) is int and revision==instance.revision):
            return self._decision
        return UNKNOWN
