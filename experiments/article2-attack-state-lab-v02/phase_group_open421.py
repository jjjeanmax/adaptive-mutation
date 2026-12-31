"""First opening after complete reading groups, for one bound lab job.

The observer uses only ordered calls and explicit pause boundaries. A normal
job can produce exactly the same stream. The closed answer is a diagnostic
for the two lab programs and must not be used to authorize an action.
"""

READS = ('D', 'C', 'X')
ROUTINE, ACCESS = 1, 4


class Opening:
    """Consume one job from rank zero. A broken prefix is never restarted."""

    def __init__(self):
        self._rank = 0
        self._state = 'start'
        self._groups = 0

    def revoke(self):
        self._state = 'done'

    def pause(self):
        if self._state == 'start':
            self._state = 'initial_pause'
        elif self._state in ('read', 'trailing_g'):
            self._groups = min(3, self._groups + 1)
            self._state = 'pause_g' if self._state == 'trailing_g' else 'pause'
        else:
            self.revoke()

    def resume(self):
        if self._state == 'initial_pause':
            self._state = 'first'
        elif self._state in ('pause', 'pause_g'):
            ready = self._groups == 3 and self._state == 'pause_g'
            self._state = 'ready' if ready else 'next'
        else:
            self.revoke()

    def issue(self, rank, op):
        """Return a witness only at the first O, before receiving its result."""
        state = self._state
        if state == 'done':
            return False
        if type(rank) is not int or rank != self._rank or type(op) is not str:
            self.revoke()
            return False
        self._rank += 1
        if op == 'O':
            self.revoke()
            return state == 'ready'
        if state in ('start', 'first') and op == 'G':
            self._state = 'before_read'
        elif state in ('before_read', 'next', 'ready') and op in READS:
            self._state = 'read'
        elif state == 'read' and op == 'G':
            self._state = 'trailing_g'
        else:
            self.revoke()
        return False


def answers(base, witness):
    """Return original, conservative and closed-model phase masks."""
    if type(base) is not int or not 1 <= base <= 63 or type(witness) is not bool:
        raise ValueError('expected a nonempty six-phase mask and a boolean witness')
    cautious = base | ROUTINE | ACCESS if witness and not base & ACCESS else base
    return base, cautious, ACCESS if witness else base
