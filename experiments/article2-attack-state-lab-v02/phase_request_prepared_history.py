"""Prepare the previous group's history, never a future operation.

Only process a singleton speculatively. A tied successor invalidates this
candidate. Larger groups take the original path to avoid quadratic work.
The live history must remain unchanged until the input clock advances.
"""
from copy import copy

from phase_request_continuation import ContinuationHistory


class PreparedHistory(ContinuationHistory):
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._ready = None
        self.reused = self.discarded = 0

    def _preview(self):
        # Copy only mutable state written by the commit chain. The model,
        # format rules and immutable rows are shared. No new note is read.
        candidate = copy(self)
        state = candidate.tracker = copy(self.tracker)
        for key in ('live', 'retired', 'past', 'last', 'series',
                    'transfer', 'interrupted'):
            setattr(state, key, getattr(state, key).copy())
        candidate.kept = copy(self.kept)
        for key in ('_closed', '_raw', '_registrations', '_widths', '_fields'):
            setattr(candidate, key, getattr(self, key).copy())
        candidate._slots = [line.copy() for line in self._slots]
        super(PreparedHistory, candidate)._commit()
        return candidate

    def _commit(self):
        # Called by Arrival._open only on a strict advance. Keep the tracker
        # identity because begin() holds it while validating the new request.
        candidate, self._ready = self._ready, None
        if candidate is None:
            return super()._commit()
        self.tracker.__dict__.update(vars(candidate.tracker))
        self.kept = candidate.kept
        self._closed, self._raw = candidate._closed, candidate._raw
        self._registrations = candidate._registrations
        self._slots, self._fields = candidate._slots, candidate._fields
        self._widths, self.relayed = candidate._widths, candidate.relayed
        self.reused += 1

    def _stop(self):
        self._ready = None
        return super()._stop()

    def close(self, result, witness=None, *, size=None, access_source=False):
        if self._ready is not None:
            self.discarded += 1
            self._ready = None
        proof = super().close(result, witness, size=size, access_source=access_source)
        if not self.broken and len(self._closed) == 1:
            try:
                self._ready = self._preview()
            except ValueError:
                # The actual group is still open. Validate it on the next
                # tick, at the same point as the original estimator.
                self._ready = None
        return proof
