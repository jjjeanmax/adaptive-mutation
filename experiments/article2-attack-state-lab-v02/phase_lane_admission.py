"""Read the previously prepared decision at the instant of dispatch."""
from phase_lane_links import DUE, UNKNOWN


def select(table, cut, ready, now, slot, method, *, bound):
    """No client binding or stale/invalid snapshot => no singleton.

    The caller validates the session, the current generation of *both*
    aliases and the resource namespace. All timestamps are monotonic ns.
    """
    if (bound is not True or type(slot) is not int or slot not in (0, 1)
            or type(method) is not int or method not in (0, 1)):
        return UNKNOWN
    if (not all(type(x) is int for x in (cut, ready, now))
            or not 0 <= cut <= ready < now < cut + DUE):
        return UNKNOWN
    if (type(table) is not tuple or len(table) != 4 or
            any(type(x) is not int or not 0 <= x <= UNKNOWN for x in table)):
        return UNKNOWN
    return table[2*slot+method]
