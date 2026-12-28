"""Passive linkage from a separately attested service opening.

Never infer that a particular client received an opening reply. The service
adapter must verify a unique, successful access event for this exact call,
scope and binding change. A phase is estimated by the existing model only.
"""
from typing import NamedTuple

from phase_request_changed_exchange import ChangedExchange
from phase_request_handler_history import OPEN
from phase_request_next_exchange import NextExchange, Note
from phase_request_two_lines import GAP


class _Link(NamedTuple):
    name: str
    service: int
    at: int
    first: bool
    token: str


class ServiceExchange(ChangedExchange):
    """Serial observation, current request first, its outcome after delivery."""

    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._link = {}
        self._continued = set()

    def _commit(self):
        batch = {}
        for (_, _, row), raw in zip(self._closed, self._raw, strict=True):
            batch.setdefault(row[0], []).append(raw)
        for lane, items in batch.items():
            previous = self._link.pop(lane, None)
            if len(items) != 1:
                continue
            call, result, witness, checked = items[0]
            if (checked and witness is True and call.method == 'POST'
                    and call.kind == OPEN and result.status == 200
                    and call.before != result.after):
                self._link[lane] = _Link(result.after, call.service, self.tracker.tick,
                                         True, call.token)
            elif (call.token in self._continued and previous is not None
                  and call.before == result.after == previous.name
                  and result.status is not None and 200 <= result.status < 300):
                self._link[lane] = previous._replace(at=self.tracker.tick,
                                                     first=False, token=call.token)
        self._continued.clear()
        super()._commit()

    def _open(self, at, q, receipts, notice):
        super()._open(at, q, receipts, notice)
        for lane, link in tuple(self._link.items()):
            # If an opening has a client report, the original gate handles it.
            # Never answer from the service alone after a partial/conflicting row.
            if (at-link.at > GAP or
                    (link.first and (any(r.token == link.token for r in receipts)
                        or any(type(n) is Note and n.token == link.token for n in self._batch)))):
                del self._link[lane]

    def _predict(self, q, at, change, proof):
        entry = self.tracker.live.get(q.before)
        if entry is not None and not entry[3] and self._active:
            lane = entry[0]
            link = self._link.get(lane)
            if (link is not None and q.method == 'GET' and link.name == q.before
                    and link.service == q.service and 0 < at-link.at <= GAP
                    and not any(row[0] == lane for _, _, row in self._closed)):
                if link.first:
                    self._eligible[lane] = link.token, True
                # A later read still needs NextExchange's exact agreement for
                # the immediately preceding call. No renewal from silence.
                estimate = NextExchange._predict(self, q, at, change, proof)
                if self.recovered:
                    self._continued.add(q.token)
                return estimate
        return super()._predict(q, at, change, proof)
