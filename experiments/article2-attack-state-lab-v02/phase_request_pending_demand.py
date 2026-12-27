"""Passive use of a pending arithmetic dependency. No labels or computed values."""
from dataclasses import dataclass

ADD = 1
GROUP = 2


@dataclass(frozen=True)
class Snapshot:
    """Anonymous local nodes: (id, operation, input ids). Leaves are in pending.

    Inputs include only operands that are waiting, not constant parameters.
    A missing snapshot, bad topology or stale view supplies no positive claim.
    """
    registered: int
    expires: int
    pending: tuple
    nodes: tuple


def key_ok(key):
    return type(key) is tuple and len(key)==4 and all(type(v) is int and v>=0 for v in key)


def trace(view, key, issued):
    """Return bitwise evidence for the two final uses of an input."""
    if (not key_ok(key) or not isinstance(view,Snapshot) or type(issued) is not int
            or type(view.registered) is not int or type(view.expires) is not int
            or not 0<=view.registered<issued<view.expires):
        return 0
    if type(view.pending) is not tuple or type(view.nodes) is not tuple:
        return 0
    seen = {}
    consumers = set()
    for pair in view.pending:
        if type(pair) is not tuple or len(pair)!=2:
            return 0
        node,source = pair
        if type(node) is not int or node in seen or not key_ok(source):
            return 0
        seen[node] = ('leaf',source==key)
    mask = 0
    for entry in view.nodes:
        if type(entry) is not tuple or len(entry)!=3:
            return 0
        node,op,inputs = entry
        if (type(node) is not int or node in seen or type(inputs) is not tuple
                or len(inputs)!=1 or type(inputs[0]) is not int or inputs[0] not in seen):
            return 0
        prior,live = seen[inputs[0]]
        if op=='plus' and prior=='leaf':
            pass
        elif op=='sum' and prior=='plus':
            if live:
                mask |= ADD
        elif op=='mod' and prior=='plus':
            pass
        elif op=='index' and prior=='mod':
            if live:
                mask |= GROUP
        else:
            return 0
        seen[node] = op,live
        consumers.add(inputs[0])
    if any(n not in consumers and op not in ('sum','index') for n,(op,_) in seen.items()):
        return 0
    return mask


def decide(first, second, key, issued):
    """Report each view and their intersection only on exact agreement."""
    a,b = (trace(view,key,issued) for view in (first,second))
    return a,b,a if a==b else 0


def applicable(mask, answer_key, key, issued, read, at, due, expires, revoked):
    """The consumer supplies its current revocation status under local serialization."""
    return (type(mask) is int and mask in (ADD,GROUP) and key_ok(key)
            and key_ok(answer_key) and answer_key==key and revoked is False
            and all(type(t) is int for t in (issued,read,at,due,expires))
            and 0<=issued<=read<at<min(issued+due,expires))
