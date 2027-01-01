"""Local predictions for a bounded, additive report of positive values.

Versions and the expected sizes come directly from the two registrars.
The sensor mirrors can agree on the wrong content. This is not authentication.
"""
from collections import Counter


def estimate(active, grants, selection, *, weighted=True):
    """Return exact identifiers (read beyond mandate, affects total), or None."""
    if active is None or grants is None or selection is None:
        return None
    try:
        task, rev, count, size = active
        generation, allowed = grants
        version, rows, copy = selection
        if (generation != task or version != rev or rows != copy or
                type(count) is not int or type(size) is not int or
                not 0 < count <= 4096 or not 0 < size <= 4096 or
                len(allowed) != count or len(set(allowed)) != count or len(rows) != size):
            return None
        keys = set()
        weights = Counter()
        for key, obj, weight in rows:
            if (type(key) is not int or key in keys or type(obj) is not int
                    or type(weight) is not int or weight not in (-1,1)):
                return None
            keys.add(key)
            weights[obj] += weight
        if any(type(k) is not int for k in allowed):
            return None
        excess = tuple(sorted(set(weights).difference(allowed)))
        return excess, tuple(k for k in excess if not weighted or weights[k])
    except (ValueError,TypeError):
        return None
