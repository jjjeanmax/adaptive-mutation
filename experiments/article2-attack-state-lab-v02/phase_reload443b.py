"""Preserve q0 when a routine lookup after a stale endpoint is possible.

This is a one-sided guard for a serial task. It does not positively
identify a benign task, a malicious actor, or an autonomous agent.
"""
from phase_retirement442b import ConsistentRetirement
from phase_request_graph402 import _check_op, _check_code


LEVELS = ('triple', 'catalog', 'any', 'confirmed')


def routine_possible(history, op, retired, level='catalog'):
    _check_op(op)
    if type(retired) is not bool or level not in LEVELS:
        raise ValueError('invalid evidence or hypothesis')
    if not history or op != 'G':
        return False
    last, code = history[-1]
    _check_op(last)
    _check_code(code)
    if code not in (409, None):
        return False
    if level == 'any':
        return True
    if last != 'C':
        return False
    if level == 'confirmed':
        return retired
    if level == 'triple':
        return len(history) == 3 and all(
            action == 'C' and status in (200, None) for action, status in history[:-1])
    return True


class ReloadGuard(ConsistentRetirement):
    def __init__(self, base, labelled_lines, level='catalog'):
        if level not in LEVELS:
            raise ValueError('unknown reload model')
        super().__init__(base, labelled_lines)
        self.level = level

    def answer(self, history, op, retired):
        original = super().answer(history, op, retired)
        return original | int(routine_possible(history, op, retired, self.level))
