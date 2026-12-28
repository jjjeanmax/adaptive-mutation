"""One-job passive guard for a fresh, technically explained opening retry.

The trusted source must distinguish contention from every other error.
Call forecast once per request and close once per completed operation.
A receipt is not evidence that a previous refusal was technical.
"""
from typing import NamedTuple

from phase_admission_cause import AdmissionCause, _opening
from phase_request_direct import DirectHistory
from phase_request_handler_history import COUNT, OPEN
from phase_request_two_lines import DEPTH, GAP, METHOD


class Retry(NamedTuple):
    previous: object
    started: int
    closed: int

    def matches(self, q, at):
        old = self.previous
        return (_opening(old) and _opening(q) and old.before == q.before
                and old.service == q.service and old.token != q.token
                and all(type(t) is int for t in (self.started, self.closed, at))
                and 0 <= self.started < self.closed < at <= self.started + GAP)


class _Features(DirectHistory):
    """Diagnostic only. Filter the tree's input, never the tracked past."""
    suffix = ()
    removed = 0

    def _view(self, q, k, at):
        history, span, transfer = super()._view(q, k, at)
        if self.suffix and all(item.matches(q, at) for item in self.suffix):
            n = len(self.suffix)
            failure = (METHOD['POST'], 2, q.service*COUNT + OPEN)
            if history[-n:] == (failure,)*n:
                history = history[:-n]
                self.removed = n
        return history, span, transfer


class TechnicalRetry(AdmissionCause):
    """Protect the prior alternatives. A technical retry does not prove q0.

    Diagnostic ablation uses a separate instance. Do not deploy it or use
    it to delete candidates from the production answer.
    """
    def __init__(self, model, rules, *, ablation=False):
        super().__init__(model, rules)
        if type(ablation) is not bool:
            raise ValueError('ablation')
        self.ablation = ablation
        self._suffix = ()
        self.support = False
        self.removed = 0
        self.prior_mask = None
        if ablation:
            for state in self._states:
                state.tracker = _Features(model)

    def forecast(self, at, q, receipts=(), **kwargs):
        reset = any(kwargs.get(k) is not None for k in ('notice', 'change'))
        if (reset or self.broken or self.unknown or not self._suffix
                or not self._suffix[-1].matches(q, at)):
            self._suffix = ()
        suffix = tuple(r for r in self._suffix if r.matches(q, at))
        self._suffix = suffix
        if self.ablation:
            for state in self._states:
                state.tracker.removed = 0
                state.tracker.suffix = suffix if not self.policy_seen else ()
        pair, mask = super().forecast(at, q, receipts, **kwargs)
        self.prior_mask = mask
        self.support = bool(suffix and not self.broken and not self.unknown)
        self.removed = 0
        if self.ablation:
            self.removed = max(state.tracker.removed for state in self._states)
            for state in self._states:
                state.tracker.suffix = ()
        elif self.support:
            mask |= 1
        return pair, mask

    def close(self, result, witness=None, *, size=None, access_source=False,
              decisions=(), closed=None):
        call = self._pending
        super().close(result, witness, size=size, access_source=access_source,
                      decisions=decisions, closed=closed)
        if self.cause == 'busy' and not self.unknown and not self.broken:
            self._suffix = (*self._suffix, Retry(call, self._at, closed))[-DEPTH:]
        else:
            self._suffix = ()
