"""Conditional role sets for two concurrent teaching tasks on committed data.

The verified input is (draft column, applied column) relative to a grant.
No caller-supplied mode, current task label or outcome of a later read.
The numbered columns and correction rules apply ONLY to the frozen exercise,
not to incident attribution. An invalid stream cannot authorize any action.
"""
from itertools import product

ALL = 63
ARMS = ('forced', 'cautious', 'independent', 'version', 'session', 'no_early', 'alone')
ORDER = tuple(product((1, 2), (1, 2), (0, 1)))  # version, part, lane


def valid(step):
    return (type(step) is tuple and len(step) == 2 and all(type(x) is int for x in step)
            and step[0] in (3, 5) and step[1] in (0, step[0]))


def possible(current, others):
    """Union over all still possible correction rules.

    Mixed corrections rule out both unconditional policies. A single
    correction pattern still has an unconditional explanation, so even
    a corrected page does not certify routine work.
    """
    draft, applied = current
    only_routine = 1 << applied
    if any(bool(item[1]) != bool(applied) for item in others):
        return only_routine
    return 1 | (1 << draft)


class History:
    """One instance per two-lane session, in coordinator order.

    Input adapter authenticates task keys, versions, grant, sender and store
    records, checks their availability at the cutoff and verifies freshness.
    None denotes a known gap. Contradictions invalidate the stream.
    """
    def __init__(self):
        self._steps = {}
        self._valid = True

    def append(self, version, part, lane, step):
        key = version, part, lane
        old = self._steps
        invalid = [ALL] * len(ARMS)
        if (not self._valid or len(old) >= len(ORDER)
                or any(type(x) is not int for x in key)
                or key != ORDER[len(old)] or step is not None and not valid(step)):
            self._valid = False
            return invalid
        first = old.get((version, 1, lane))
        if first is not None and step is not None and first != step:
            self._valid = False
            return invalid
        old[key] = step
        if step is None:
            return invalid
        prior = [(k, row) for k, row in old.items() if row is not None and k != key]
        forced = 1 << step[1]
        cautious = (1 | forced) if step[1] else 41
        return [
            forced, cautious, possible(step, ()),
            possible(step, (row for (v, p, l), row in prior if v == version)),
            possible(step, (row for k, row in prior)),
            possible(step, (row for (v, p, l), row in prior
                            if not (v == version and p == 1 and l != lane))),
            possible(step, (row for (v, p, l), row in prior if l == lane)),
        ]


def replay(steps):
    observer = History()
    return [observer.append(*key, step) for key, step in zip(ORDER, steps, strict=True)]
