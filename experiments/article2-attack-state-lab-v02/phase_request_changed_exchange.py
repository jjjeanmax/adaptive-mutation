"""Restrict one-use recovery to a visible change in operation.

This restriction is experimental. A change in the request format is not
evidence of a change in purpose. Observe the original fields only.
"""
from phase_request_handler_history import UNMAPPED
from phase_request_next_exchange import NextExchange


def changed(previous, current):
    if previous.method != current.method:
        return True
    return (0 < previous.kind < UNMAPPED and 0 < current.kind < UNMAPPED
            and previous.kind != current.kind)


class ChangedExchange(NextExchange):
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._previous = {}

    def _commit(self):
        for (_, _, row), (call, _, _, _) in zip(self._closed, self._raw, strict=True):
            self._previous[row[0]] = call
        super()._commit()

    def _predict(self, q, at, change, proof):
        entry = self.tracker.live.get(q.before)
        if entry is not None:
            lane = entry[0]
            prev = self._previous.get(lane)
            if prev is None or prev.before != q.before or not changed(prev, q):
                self._eligible.pop(lane, None)
        return super()._predict(q, at, change, proof)
