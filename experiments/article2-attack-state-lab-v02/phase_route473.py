"""Online, symbol-only routing discontinuity correction for a serial task.

An execution boundary is an independent optional input. A different service
instance is evidence for recomputing a first-action mask, not a new task.
Never infer benign work from a close or use a subsequent status as a feature.
"""
from phase_scope467 import ALPHABET, _check_code


class Route:
    __slots__ = ('rows','mode','state','last','mask','code','pending','choices')
    MODES = ('base','reset','instance','both','direct','ungated','uncertain','code')

    def __init__(self, machine, mode='both'):
        if mode not in self.MODES:
            raise ValueError('unknown rule')
        self.rows, self.mode = machine.rows, mode
        self.pending = None
        self._reset()

    def _reset(self):
        self.state = 0
        self.last = self.mask = self.code = None

    def begin(self, op, destination, *, new=False):
        if (self.pending is not None or type(op) is not str or op not in ALPHABET
                or type(new) is not bool or
                (destination is not None and
                 (type(destination) is not str or not destination or op == 'G'))):
            raise ValueError('invalid, unbound or overlapping request')
        if new and self.mode not in ('base','instance'):
            self._reset()
        raw, self.choices = self.rows[self.state][op]
        changed = (destination is not None and self.last is not None and self.last != destination)
        self.pending = (op, destination, raw)
        if not changed or self.mode in ('base','reset'):
            return raw
        start = self.rows[0][op][0]
        if self.mode == 'ungated':
            return start
        # The direct comparator below uses a direct-history table, no
        # previous phase. No recursive feedback from the correction.
        if self.code not in (None,409):
            return raw
        if self.mode in ('direct','code'):
            return start
        if self.mask not in (2,4,8,16,32):
            return raw
        return (raw | start) if self.mode == 'uncertain' else start

    def finish(self, code):
        if self.pending is None:
            raise ValueError('missing operation')
        _check_code(code)
        op, dest, mask = self.pending
        self.state = self.choices.get(code,0)
        if op != 'G':
            self.last, self.mask, self.code = dest, mask, code
        self.pending = None
