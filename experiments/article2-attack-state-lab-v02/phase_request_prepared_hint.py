"""Passive projection for an individual request whose object is unavailable.

The owner is still PhaseStream. Only a genuinely earlier, closed line can
supply this projection. The authenticated early reply influences this one
output only. At close we check the full transition against the projection
before accepting any new status. Never use this interface to act on a task.
"""
from collections import Counter

from phase_request_object_choice import Answer, select
from phase_request_prepared_stream import PreparedStream, _UNCERTAIN
from phase_request_repair import evidence
from phase_request_streaming import (
    PhaseStream, Hint, Estimate, ALL, LIMIT, Evidence, Context, identity, status, view,
)


class HintStream(PreparedStream):
    """Same contract as PreparedStream. prepared_hints counts only the new path."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.prepared_hints = 0
        self._registered = {}

    def _stop(self):
        self._registered.clear()
        return super()._stop()

    def receipt(self, record, *, verified):
        if not super().receipt(record, verified=verified):
            return False
        # The two completion clocks share a domain. A reversed pair is
        # unusable even if a later record appears with the same identifier.
        if record.arrived < self._registered[record.request]:
            self._inbox[record.request] = False
            return False
        return True

    def _advance(self, name, tick, observed):
        item = self._waiting.get(name)
        if item is not None:
            for _, event in item[1]:
                del self._registered[event.request]
        super()._advance(name, tick, observed)

    def _projectable(self, tick, observed, field, complete):
        if (complete is not True or self._open is not None or self._pending is not None
                or type(tick) is not int or type(observed) is not int or observed <= self._at
                or not self.valid):
            return False
        try:
            rid, name = identity(field)
        except ValueError:
            return False
        order = self._order._order
        closed = self._closed.get(name)
        return (closed is not None and tick - closed.at <= LIMIT
                and tick > self._base._state.last_close and tick > order.last
                and len(order.seen) < 65536 and rid not in order.seen
                and name not in order.closed)

    def begin(self, tick, observed, fields, *, complete):
        if (type(fields) is not tuple or len(fields) != 1 or type(fields[0]) is not Hint
                or not self._projectable(tick, observed, fields[0], complete)):
            return super().begin(tick, observed, fields, complete=complete)
        self._size = 1
        field = fields[0]
        closed = self._closed[field.before]
        rec = closed.event
        code = status(rec, self._inbox[rec.request], observed, verified=True)
        hidden = type(closed.field) is Hint
        self.counts['n'] += 1
        self.counts['retained'] += int(code is not None)
        self.counts['marked'] += int(hidden)
        self.counts['retained_hidden'] += int(hidden and code is not None)
        history = closed.matched if code is not None else closed.missing
        # The question is bound to the lineage's internal token. The noisy
        # repeat bit is discarded just as it is in the authoritative owner.
        token = self._order._index[field.before]
        hint = field._replace(before=token, repeated=None)
        choice = select(closed.table, self._base._state.confirmed, self.scope, tick, hint)
        choices = (choice,)
        self._pending = tick, observed, fields, choices, history, rec.request
        self._result = None
        return choices

    def issue(self, cutoff, replies, *, trusted):
        if self._pending is None or type(self._pending[2][0]) is not Hint:
            return super().issue(cutoff, replies, trusted=trusted)
        tick, _, fields, choices, hist, _ = self._pending
        if type(cutoff) is not int or cutoff <= tick or self._result is not None:
            self._stop()
            return _UNCERTAIN
        field, choice = fields[0], choices[0]
        mask = choice.fallback
        accepted = None
        q = choice.question
        if (q is not None and trusted is True and type(replies) is dict
                and replies.keys() == {field.request}):
            reply = replies[field.request]
            fact = evidence(q, reply, tick, cutoff, self._base._state.margin)
            if fact is not None:
                mask = choice.yes if fact[1] else choice.no
                # Snapshot only the immutable admitted fact. Do not retain
                # caller-owned dictionaries, unrelated or rejected entries.
                accepted = Answer(q, fact[1], reply.received)
        fixed = q is None or choice.yes == choice.no
        if not fixed and field.method == 'POST' and 16 in (choice.yes, choice.no):
            mask = 16
        elif fixed and mask == ALL and hist.tail:
            tail = tuple((m, c, s == field.service) for m, c, s in hist.tail)
            # A hidden object cannot be looked up in the earlier object map.
            mask = self._resolve(Context(field.method, tail), bool(hist.prefix))
        sig = view(hist.start, field.service) if field.method == 'GET' else None
        proof = Evidence(field.method == 'GET' and hist.groups < 2, self._witness(sig),
                         sig is not None and any(not 200 <= code < 300 for code in sig.codes))
        out = (Estimate(proof.variants(mask)[2], mask, proof),)
        self._result = cutoff, out, accepted
        self.prepared_hints += 1
        return out

    def close(self, links, at, codes, *, verified):
        if self._pending is not None and type(self._pending[2][0]) is Hint:
            if self._result is None:
                return self._stop()
            tick, observed, fields, choices, _, _ = self._pending
            cutoff, out, accepted = self._result
            self._pending = self._result = None
            public = self.counts
            self.counts = Counter()
            try:
                original = PhaseStream.begin(self, tick, observed, fields, complete=True)
            finally:
                self.counts = public
            replies = {} if accepted is None else {fields[0].request: accepted}
            if (original != choices or PhaseStream.issue(
                    self, cutoff, replies, trusted=accepted is not None) != out):
                return self._stop()
        if not super().close(links, at, codes, verified=verified):
            return False
        for link in links:
            self._registered[link.request] = self._at
        return True
