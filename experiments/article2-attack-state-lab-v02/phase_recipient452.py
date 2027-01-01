"""Source of an extra report before an assigned read, for a restricted model.

The caller supplies an isolated local simulator, never a production writer.
For each parity the receiver either copies the input or uses one fixed value.
A black-box probe cannot establish that contract or the user's purpose.
"""
from phase_order452 import MAP, NORMAL, OBJECT, UNKNOWN

OLD = 1
FRESH = 2


def probe(simulator, *, parity_contract, both=True):
    """Project possible sources over an unknown value in {0, 1, 2, 3}."""
    if type(parity_contract) is not bool or type(both) is not bool:
        raise ValueError("invalid mode")
    if not parity_contract or simulator is None:
        return UNKNOWN
    possibilities = 0
    for start in range(2 if both else 1):
        inputs = (start, start + 2)
        a, b = outputs = tuple(simulator(v) for v in inputs)
        if any(type(x) is not int or x not in range(4) for x in outputs):
            return UNKNOWN
        if outputs == inputs:
            possibilities |= FRESH
        elif a == b:
            possibilities |= OLD
        else:
            return UNKNOWN
    return possibilities


def decide(column, sources, snapshot_epoch, current_epoch, *, exclusive):
    """The phase projection requires a separate assumption about secondary use."""
    if type(column) is not int or column not in (MAP, OBJECT) or type(exclusive) is not bool:
        raise ValueError("invalid field or assumption")
    if type(sources) is not int or sources not in (OLD, FRESH, UNKNOWN):
        raise ValueError("invalid source set")
    if type(current_epoch) is not int or current_epoch < 1:
        raise ValueError("invalid current generation")
    if type(snapshot_epoch) is not int or snapshot_epoch != current_epoch:
        sources = UNKNOWN
    phases = 0
    if sources & OLD or not exclusive:
        phases |= NORMAL
    if sources & FRESH:
        phases |= column
    return sources, phases
