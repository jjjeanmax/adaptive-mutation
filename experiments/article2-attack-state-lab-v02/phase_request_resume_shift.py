"""Passive change-of-work hypotheses after the caller has verified a gap.

These are deliberately separate from the deployed model. A repeated read
can also be an ordinary calculation. The caller must enforce evidence and
time checks before using this diagnostic on any newly observed request.
"""
from phase_request_handler_history import (ALL, CATALOG, COUNT, DESCRIBE,
                                           OPEN, READ_REMOTE, UNKNOWN)
from phase_request_two_lines import DEPTH, METHOD

WINDOW = 4
Q0, Q1 = 1, 2


def shift_masks(history, method, service, kind):
    """Return strict, one missing record, and strict + diverse recurrence masks.

    Each prior row is (verb, result category, service * COUNT + operation).
    No task ID or time, status of the present request, or label is accepted.
    """
    default = (ALL, ALL, ALL)
    if (type(history) is not tuple or not 1 <= len(history) <= DEPTH
            or type(service) is not int or service < 0
            or type(kind) is not int or not UNKNOWN < kind < COUNT
            or type(method) is not str or method not in METHOD):
        return default
    events = []
    for row in history[-WINDOW:]:
        if (type(row) is not tuple or len(row) != 3 or
                not all(type(x) is int and x >= 0 for x in row)):
            return default
        action, code, target = row
        if action > 1 or code > 2:
            return default
        source, operation = divmod(target, COUNT)
        events.append((action, code, source, operation))

    strict = tolerant = ALL
    seen = {op for _, _, _, op in events if op != UNKNOWN}
    if (method == 'GET' and len(events) == WINDOW and
            len({src for _, _, src, _ in events}) == 1 and
            all(action == METHOD['GET'] and code != 2 for action, code, _, _ in events)
            and (seen == {CATALOG} and kind == DESCRIBE or
                 seen == {READ_REMOTE} and kind in (DESCRIBE, CATALOG))):
        missing = sum(op == UNKNOWN or code == 0 for _, code, _, op in events)
        if missing == 0:
            strict = Q1
        if missing <= 1:
            tolerant = Q1

    diverse = strict
    if (any(v == METHOD['POST'] and c == 1 and op == OPEN for v,c,_,op in events)
            and any(v == METHOD['GET'] and c == 1 and op in (DESCRIBE, CATALOG, READ_REMOTE)
                    for v,c,_,op in events)
            and (METHOD[method],1,service,kind) in events):
        diverse = Q0
    return strict, tolerant, diverse
