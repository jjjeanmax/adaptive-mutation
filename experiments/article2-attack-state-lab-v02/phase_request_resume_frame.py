"""Recompute, never extend the lifetime of an answer from a previous call."""
from phase_request_task_intake import UNKNOWN
from phase_request_two_lines import GAP, DEPTH


def restart_masks(model, history, method, service, kind):
    """Union over all nonempty suffixes, followed by the full-length control.

    Subsets are views of already closed observations. They are *not*
    independent votes. Agreement cannot establish a ground-truth purpose.
    """
    if not history or not kind:
        return UNKNOWN, UNKNOWN
    if type(history) is not tuple or len(history) > DEPTH:
        raise ValueError('bad completed history')
    one = fixed = 0
    for length in range(1, len(history) + 1):
        a, b = model.infer(history[-length:], method, service, kind)
        if not (type(a) is type(b) is int and 1 <= a <= 63 and 1 <= b <= 63):
            raise ValueError('invalid phase set')
        one |= a
        fixed |= b
    return (one, fixed), (a, b)


def can_resume(at, last, changed, margin, confirmed):
    """A fresh in-flight call must be verified separately by the worker."""
    return (confirmed is True and last >= 0 and at - last > GAP + margin
            and (changed is None or changed.received + margin < last))
