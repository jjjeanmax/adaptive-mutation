"""Passive archive candidate, operating on admissible phase sets only."""

ALL = 63
ROUTINE = 1
CROSS_ZONE = 16


def variants(original, precise=None, coarse=None):
    """Return control, narrow-only, widen-only, combined in this order.

    Missing timing information cannot trigger either change. The two
    resolutions are sensitivity checks on the same measurement.
    """
    for value in (original, precise, coarse):
        if value is None and original is not None:
            continue
        if type(value) is not int or not 1 <= value <= ALL:
            raise ValueError("expected a nonempty six-phase mask")
    if precise == coarse == CROSS_ZONE:
        if original == ALL:
            return original, CROSS_ZONE, original, CROSS_ZONE
        if original == ROUTINE:
            return original, original, ROUTINE | CROSS_ZONE, ROUTINE | CROSS_ZONE
    return (original,) * 4
