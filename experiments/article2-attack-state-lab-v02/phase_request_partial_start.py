"""Passive two-history inference for a verified serial task.

The caller must know whether primary evidence is available at decision
time. A lost primary request may have an independent, contemporaneous
start marker. No marker means no call to issue() and no estimate.
"""
from phase_request_marginal import choices, _check_status


class PartialStart:
    """Keep the original history isolated from partially observed starts."""

    def __init__(self, model):
        self._primary = model.stream()
        self._starts = model.stream()
        if self._primary is self._starts:
            raise ValueError("two independent streams required")
        self._pending = None
        self._next = 0

    def compare(self, number, method, op, *, primary):
        """Return primary, continuous and selected phase masks."""
        if self._pending is not None:
            raise ValueError("previous request still pending")
        if type(number) is not int or number < self._next or type(primary) is not bool:
            raise ValueError("invalid number or source")
        choices(method, op)
        main = self._primary.issue(number, method, op) if primary else None
        alt = self._starts.issue(number, method, op)
        self._pending = primary
        self._next = number + 1
        return main, alt, main if primary else alt

    def issue(self, number, method, op, *, primary):
        return self.compare(number, method, op, primary=primary)[2]

    def finish(self, status=None):
        """Only primary events may contribute an observed result."""
        primary = self._pending
        if primary is None:
            raise ValueError("no request pending")
        if status is not None:
            if not primary:
                raise ValueError("result unavailable for start marker")
            _check_status(status)
        if primary:
            self._primary.finish(status)
        self._starts.finish(status)
        self._pending = None
