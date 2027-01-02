"""Two training archives vote on a prefix. Never use a future role at inference.

The training target is whether a line ever left q0. A positive class does
not imply that every operation belongs to q1-q5. Only serial lines with a
trusted boundary are admissible. No access control is performed here.
"""
from collections import Counter
from math import log
from types import MappingProxyType

from phase_request_graph402 import OPS, _check_code, _check_op

CUT = log(19.0)


def learn(lines):
    """Estimate row-normalised log ratios using one half count per symbol."""
    rows = (Counter(), Counter())
    for line in lines:
        if not line:
            continue
        row = rows[int(any(q for _, q in line))]
        prev = None
        for op, q in line:
            _check_op(op)
            if type(q) is not int or not 0 <= q < 6:
                raise ValueError('bad class')
            row[prev, op] += 1
            prev = op
    if not all(rows):
        raise ValueError('both training classes required')
    scores = {}
    for prev in (None, *sorted(OPS)):
        n0, n1 = (sum(r[prev, op] for op in OPS) + len(OPS)/2 for r in rows)
        for op in OPS:
            scores[prev, op] = log(((rows[1][prev, op]+0.5)*n0) /
                                   ((rows[0][prev, op]+0.5)*n1))
    return MappingProxyType(scores)


def _one(m):
    return m > 0 and not m & (m-1)


def refine(mask, event, direct, op, vote, previous=(None, None)):
    """Return mixed, local-only and profile-only versions in that order."""
    _check_op(op)
    if (type(vote) is not int or vote not in (-1, 0, 1)
            or any(type(m) is not int or not 0 < m < 64 for m in (mask, event, direct))):
        raise ValueError('invalid mask or vote')
    if type(previous) is not tuple or len(previous) != 2:
        raise ValueError('bad preceding observation')
    last, code = previous
    if last is None:
        if code is not None:
            raise ValueError('completion without request')
    else:
        _check_op(last)
        _check_code(code)
    if _one(mask):
        return (mask,)*3
    local = event if event == direct and _one(event) and event & mask else mask
    profile = mixed = mask
    if vote < 0 and mask & 1:
        profile = mixed = 1
    # In the training application registry lookups can also be preparatory q0
    # actions on lines that go on to have an incident. Do not remove q0 there.
    # Exception only after a directly adjacent training-supported request.
    follow = previous in (('D', 200), ('C', 401), ('X', 401))
    if vote > 0 and (op != 'G' or follow):
        active = mask & ~1
        if _one(active):
            profile = mixed = active
        elif local != mask and local & active:
            mixed = local
    return mixed, local, profile


class Evidence:
    """One instance per task. Restart at explicit task reassignment.

    An absent request breaks adjacency. It is not a new task, and the next
    visible observation does not earn an extra start-of-task likelihood.
    """
    def __init__(self, models):
        if len(models) != 2:
            raise ValueError('need two sources')
        self.models = models
        self.scores = (0., 0.)
        self.prev = None
        self.gap = False

    def observe(self, op):
        if op is not None:
            _check_op(op)
            if not self.gap:
                self.scores = tuple(x + m[self.prev, op]
                                    for x, m in zip(self.scores, self.models, strict=True))
        self.prev = op
        self.gap = op is None
        if self.gap:
            return 0
        if min(self.scores) >= CUT:
            return 1
        if max(self.scores) <= -CUT:
            return -1
        return 0
