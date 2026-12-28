"""Refine a proper ambiguous prediction only from a prior linked branch.

The predicted set is for passive measurement. No inference here authenticates
a task or authorizes a decision. A full abstention cannot be overridden.
"""

ALL = 63


def refine(previous, branches, linked, *, retain_routine=True):
    if (type(previous) is not int or not 1 <= previous <= ALL or
            type(branches) is not tuple or len(branches) != 2 or
            any(type(x) is not int or not 0 <= x <= ALL for x in branches) or
            type(retain_routine) is not bool or
            (linked is not None and (type(linked) is not int or linked not in (0, 1)))):
        raise ValueError('invalid phase refinement input')
    if linked is None or previous == ALL or previous.bit_count() == 1:
        return previous
    choice = branches[linked]
    if choice.bit_count() != 1 or not (choice & previous):
        return previous
    return choice | (previous & 1 if retain_routine else 0)
