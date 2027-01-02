"""Functional tests of demand and credit, limited to two toy accounts.

The observer receives only a vector of dry-run outputs. A prediction about
the agreed account and a hypothesis about the phase are separate quantities.
"""

RULES = ('cause', 'direct', 'joint')
UNKNOWN = (3, 63)


def probes(request, total, state):
    """Run on isolated copies, including forced input when demand ceases."""
    a, b = state
    return tuple((bool(request(pair)), tuple(total(pair, x) for x in (0, 1, 2)))
                 for pair in ((a, b), (0, b), (a, 0), (0, 0)))


def decide(rows, rule='joint'):
    """Bit 1 means agreed credit, bit 2 other credit. Phase uses six bits."""
    if rule not in RULES:
        raise ValueError(rule)
    if rows is None or len(rows) != 4 or any(row is None for row in rows):
        return UNKNOWN
    calls = tuple(row[0] for row in rows)
    if not calls[0] or calls[3]:
        return UNKNOWN
    cause = {(False, True): 1, (True, False): 2}.get(calls[1:3], 3)
    if rule == 'cause':
        return cause, cause if cause != 3 else 63
    slopes = []
    for _, values in rows:
        if values is None or len(values) != 3 or None in values:
            return UNKNOWN
        x, y, z = values
        if y - x != z - y or y < x:
            return UNKNOWN
        slopes.append(y - x)
    full, left, right, zero = slopes
    if full <= 0 or zero != 0:
        return UNKNOWN
    effect = {(0, full): 1, (full, 0): 2}.get((left, right), 3)
    if effect == 3:
        return UNKNOWN
    # A direct rule takes the projected recipient as the phase proxy.
    # Agreement adds no evidence about the legitimacy of that recipient.
    return effect, effect if rule == 'direct' or cause == effect else 63
