"""Passive two-recipient consistency under explicitly registered fault sets.

Inputs are *already bound* to one task, revision and registration clock.
A consistent recipient is not evidence that the operation was authorized.
"""
from .task_acceptance import Finding, number, text

SOURCES=('receipt','charge','revision')
SINGLE=(('receipt',),('charge',),('revision',))
SHARED=SINGLE+(('receipt','charge'),)
UNRESTRICTED=(SOURCES,)


def compatible(units, readings, failure_sets, *, at):
    """Eliminate only units contradicted outside every possible failure set.

    Each set is one possible collection of compromised or inaccurate sources.
    The transport, binding, time of availability and predeclared assumptions
    must be checked before passing this operation's findings here. Missing
    data provide no constraint. Never combine observations from different cuts.
    """
    if not (number(at) and type(units) is list and len(units)==2 and all(map(text,units))
            and units[0]!=units[1] and type(readings) is dict and readings.keys()==set(SOURCES)
            and type(failure_sets) is tuple and 0<len(failure_sets)<=8
            and all(type(g) is tuple and all(s in SOURCES for s in g) for g in failure_sets)):
        return Finding(None,'invalid_model')
    known={}
    for source,item in readings.items():
        if not isinstance(item,Finding):
            return Finding(None,'invalid_reading')
        if item.unit is None:
            continue
        if not number(item.valid_until) or item.unit not in units:
            return Finding(None,'invalid_reading')
        if at<item.valid_until:
            known[source]=item
    viable=[]
    for unit in units:
        # A fault can also emit a correct value. Only conflicts need explaining.
        if any(all(src in bad or item.unit==unit for src,item in known.items())
               for bad in failure_sets):
            viable.append(unit)
    if len(viable)!=1:
        return Finding(None,'ambiguous' if viable else 'inconsistent')
    return Finding(viable[0],'conditional',min(item.valid_until for item in known.values()))
