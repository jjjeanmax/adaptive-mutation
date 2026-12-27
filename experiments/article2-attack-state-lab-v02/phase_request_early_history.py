"""Passive two-task inference with a local source receipt before prediction.

The caller consumes its own single-use marker through SourceChoice, before
the service alias can be translated. A verified slot selects history only.
As in BranchHistory, the correction of any changed key must be supplied by
a separate, trusted closing ledger before the next group. A wrong original
assignment cannot be distinguished from a valid receipt for the wrong task.
"""
from phase_request_interrupted import Interrupted
from phase_request_source_choice import BranchHistory, join
from phase_request_task_intake import UNKNOWN
from phase_request_two_lines import GAP
from phase_request_relative_span import update


class EarlyHistory(BranchHistory):
    """Use one descent when the earlier proof selects an admissible history.

    Values of 'verified' are internal results of SourceChoice.read, in
    request order. No support for assigning a new alias by guessing a slot.
    """
    def _view(self, q, k, at):
        span = update(self.series[k], q.method, at)
        t = self.transfer[k]
        return self.past[k], span, t is not None and 0 < at-t <= GAP

    def _alternative(self, q, lane, at):
        return self._infer(q, *self._view(q, lane, at))

    def _register(self, at, calls, receipts, notice):
        if notice is not None:
            self._stop()
        return self.issue(at, calls, receipts)

    def select(self, at, calls, receipts, verified, *, notice=None):
        items = self._register(at, calls, receipts, notice)
        if type(verified) is not tuple or len(verified) != len(items):
            return (UNKNOWN,)*len(items)
        comparable = (len(items) == 1 and items[0].confirmed >= 0
                      and len(self.live) == 2 and all(r[3] for r in self.live.values())
                      and all(0 < at-t <= GAP for t in self.last))
        output = []
        for item, proof in zip(items, verified, strict=True):
            lane = item.confirmed
            known = type(proof) is int and proof in (0, 1)
            if lane < 0 or item.context[lane] is None:
                output.append(UNKNOWN)
                continue
            if known and lane != proof:
                if not comparable:
                    output.append(UNKNOWN)
                else:
                    output.append(self._alternative(item.call, proof, at))
                continue
            answer = self._infer(item.call, *item.context[lane])
            if comparable and not known:
                answer = join(answer, self._alternative(item.call, 1-lane, at))
            output.append(answer)
        return tuple(output)


class NotifiedHistory(EarlyHistory, Interrupted):
    """A completed change invalidates the scale of a truncated series.

    Only the adapter for a single verified change per stream is supported.
    Interrupted owns issue/close. BranchHistory owns ledger reconciliation.
    """
    def __init__(self, model):
        Interrupted.__init__(self, 'notice')
        self.model = model

    def _register(self, at, calls, receipts, notice):
        if notice is not None and self.last_notice >= 0:
            self._stop()
        return self.issue(at, calls, receipts, notice=notice)

    def _view(self, q, k, at):
        past, span, transfer = super()._view(q, k, at)
        if self.interrupted[k] and span[4]:
            span = (*span[:4], 0)
        return past, span, transfer
