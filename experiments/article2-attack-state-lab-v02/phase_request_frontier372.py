"""Passive diagnostic of the q1/q2 boundary in a synchronous stream.

The completion channel withholds an operation on ambiguous attribution.
No scenario, schedule, previous prediction, clock, label, request contents
or future operation is a feature. Only a separate, optional dispatcher
observation can supply the actual type of an already accepted work item.
"""


class Frontier:
    def __init__(self):
        self._active = None
        self.reset()

    def _expire(self):
        if self._active is not None:
            self._active.cancel()
            self._active = None

    def reset(self):
        self._expire()
        self._previous = None
        self._directory = False
        self._ready = False
        self.depth = 0

    def reply(self, op, status):
        self._expire()
        if op is not None and (type(op) is not str or op not in tuple('GDCXOHJR')):
            raise ValueError('invalid operation')
        if status is not None and (type(status) is not int or
                                   not (status == 0 or 100 <= status <= 599)):
            raise ValueError('invalid status')
        if op is None or status is None:
            self.reset()
            return False
        self._ready = (op == 'G' and status == 200 and self._directory
                       and self._previous in ('C','D','X'))
        if op == 'G':
            self._directory = status == 200
            self.depth = self.depth+1 if self._ready else 0
        elif op not in ('D','C','X') or status in (0,409):
            self._directory = False
            self.depth = 0
        self._previous = op
        return self._ready

    def suspend(self):
        """One cooperation point only. Returns no evidence when not ready."""
        ready, self._ready = self._ready, False
        if ready:
            self._active = Candidate()
            return self._active
        return None


class Candidate:
    """One-use pending observation, scoped by object identity to a live job."""
    __slots__ = ('_active',)

    def __init__(self):
        self._active = True

    def cancel(self):
        self._active = False

    def at_dispatch(self, accepted, op, *, matched_routine_possible=True):
        if type(matched_routine_possible) is not bool:
            raise ValueError('invalid scope')
        if not self._active:
            return None
        self.cancel()
        if accepted is not self or op is None:
            return None
        if type(op) is not str or op not in tuple('GDCXOHJR'):
            raise ValueError('invalid prepared operation')
        phase = {'O':4, 'C':2, 'D':2, 'X':2}.get(op)
        if phase is None:
            return None
        return phase | int(matched_routine_possible)


def hazard(table, depth):
    """Conditional rate given this opportunity. Last bin pools the tail."""
    if type(depth) is not int or depth < 1:
        raise ValueError('not at a possible change')
    yes,total = table[min(depth,32)-1]
    if any(type(x) is not int for x in (yes,total)) or not 0 <= yes <= total:
        raise ValueError('invalid support')
    # Beta(1,1) mean. Low support does not authorize a singleton decision.
    return (yes+1)/(total+2), total


def early(table, depth, *, broad=False):
    p,n = hazard(table,depth)
    if broad:
        return 7
    if n >= 10 and p >= 0.95:
        return 4
    return None
