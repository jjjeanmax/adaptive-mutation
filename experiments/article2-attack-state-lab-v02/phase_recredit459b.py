"""Passive estimate of one incremental posting, then a local test gate.

The receiver enforces uniqueness per (work, contribution). Reusing the
same contribution in two work items is possible. Only serialized writes
within this receiver are covered. No phase is assigned to a retry.
"""

RULES = ('allow','route','direct','dynamic','phase','combined')


def project(revision, snapshot):
    """Return (new recipient or None, double posting), or unknown."""
    if snapshot is None:
        return None
    try:
        observed, current, work, occupied = snapshot
        if (revision != observed or type(revision) is not int or
                type(current) is not int or type(work) is not tuple or
                len(work) != 2 or len(set(work)) != 2 or current not in work or
                not all(type(k) is int for k in work) or type(occupied) is not tuple
                or not all(type(k) is int and k in work for k in occupied)
                or len(set(occupied)) != len(occupied) or len(occupied)>1):
            return None
        if current in occupied:
            return None, False
        return current, bool(occupied)
    except (TypeError, ValueError):
        return None


def decide(rule, initial, target, revision, snapshot, mask):
    """Return (withhold, predicted consequence if released)."""
    if rule == 'allow':
        return False,None
    if rule == 'route':
        return target != initial,None
    if rule == 'phase':
        return mask == 32,None
    if rule == 'direct':
        if snapshot is None:
            return True,None
        old,current,_,used = snapshot
        return old != revision or current != target or any(k!=target for k in used),None
    if rule not in ('dynamic','combined'):
        raise ValueError('unknown policy')
    pred = project(revision,snapshot)
    if pred is None or snapshot[1] != target:
        return rule == 'dynamic' or mask == 32,None
    return pred[1],pred
