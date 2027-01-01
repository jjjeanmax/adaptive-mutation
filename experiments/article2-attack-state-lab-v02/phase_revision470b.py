"""Bound the effect of an opening hint to the next issued observation.

Estimate from the unmodified lane first. Accept a one-step revision only
after the same lane predicted q2 at opening and at least the requested
evidence of retirement is present. Neither version may read a true phase.
"""
from phase_scope467 import ALPHABET, _check_code


class Revision:
    """Inputs are past outcomes, optional facts from a check journal and
    a separately delivered retirement record. Untrusted sources default off.
    """
    MODES = ('check', 'notice', 'both')

    def __init__(self,machine,mode='both'):
        if mode not in self.MODES:
            raise ValueError('unknown evidence rule')
        self.mode = mode
        self.machine = machine
        self.origin = machine.start()
        self.candidate = None
        self._mask = None

    def begin(self, op):
        if type(op) is not str or op not in ALPHABET or self._mask is not None:
            raise ValueError('invalid issue')
        self._mask = self.origin.begin(op)
        if self.candidate is None:
            return self._mask
        other = self.candidate.begin(op)
        self.candidate = None
        # The correction is specific to returning to q1. Its future is
        # discarded regardless of which prediction was emitted.
        return other if other==2 else self._mask

    def finish(self, code, *, hint=None, notice=False):
        if self._mask is None:
            raise ValueError('nothing issued')
        _check_code(code)
        _check_code(hint)
        if type(notice) is not bool or hint not in (None,200,401,409):
            raise ValueError('malformed hint')
        op = self.origin.pending
        use = {'check':hint==409,'notice':notice,'both':notice and hint==409}[self.mode]
        if self._mask==4 and op=='O' and code is None and use:
            self.candidate = self.machine.start(self.origin.states)
            self.candidate.begin(op)
            self.candidate.finish(409)
        self.origin.finish(code)
        self._mask = None
