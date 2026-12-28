"""Passive experiment with two views of a request history.

One instance per complete pair of serial task streams, starting before either
task's first event. Trust boundaries and ordering as in OpeningSeries. A
shorter tree input is a hypothesis, never authority to classify a real task
as routine. The original prediction and an additive alternative are retained.
"""
from typing import NamedTuple

from phase_request_direct import DirectHistory
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_opening_series import OpeningSeries
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD


class Prediction(NamedTuple):
    baseline: int
    supported: int
    grouped: int
    evidence: int


NONE, UNRESOLVED, FIRST, WAITED = range(4)


class _TimedHistory(DirectHistory):
    """Filter only the tree's view. The reconciliation ledger stays intact."""
    cuts = (0, 0)

    def _view(self, q, k, at):
        h, span, transfer = super()._view(q, k, at)
        if q.method == 'GET' and q.kind == CATALOG:
            h = h[self.cuts[k]:]
        return h, span, transfer


class RecentEvents(OpeningSeries):
    """Ablation of old tree features only. Binding and guards are unchanged."""
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self.tracker = _TimedHistory(model)

    def _open(self, at, q, receipts, notice):
        super()._open(at, q, receipts, notice)
        self.tracker.cuts = tuple(sum(at - s.issued > GAP for s in slots)
                                  for slots in self._slots)

    def _predict(self, q, at, change, proof):
        # The same-tick rotation path uses a separate transient prefix.
        if (q.before in self.tracker.live or q.method != 'GET' or q.kind != CATALOG
                or q.before not in self._lanes):
            return super()._predict(q, at, change, proof)
        lane = self._lanes[q.before]
        history = self._histories[lane]
        try:
            # At DEPTH, same-tick closures can already have evicted old rows.
            added = sum(row[0] == lane for _, _, row in self._closed)
            committed = min(DEPTH, len(self._slots[lane]))
            dropped = max(0, committed + added - DEPTH)
            fresh = max(0, self.tracker.cuts[lane] - dropped)
            self._histories[lane] = history[fresh:] if self._slots[lane] and (
                at - self._slots[lane][-1].issued <= GAP) else history
            return super()._predict(q, at, change, proof)
        finally:
            self._histories[lane] = history


class Cycle(NamedTuple):
    key: str
    service: int
    started: int
    last: int
    evidence: int
    opened: int = -1
    count: int = 0


def extend_cycle(c, at, q, r, witness, checked):
    """Only original, single, closed records. None permanently ends the prefix."""
    if (r.joined or q.before != c.key or q.service != c.service or c.count >= DEPTH
            or not 0 <= at - c.last <= GAP or (c.count and at == c.last)):
        return None
    if c.opened >= 0:
        if (q.method == 'GET' and q.kind == CATALOG and q.before == r.after
                and witness is None and r.status == 200):
            return c._replace(last=at, count=c.count+1)
        return None
    if q.method != 'POST' or q.kind != OPEN:
        return None
    if q.before != r.after:
        if witness is True and r.status == 200:
            return c._replace(key=r.after, last=at, opened=at, count=c.count+1)
        return None
    if r.status == 409 and witness is None:
        flag = WAITED if c.evidence != UNRESOLVED else UNRESOLVED
    elif (witness is None or (witness is False and not checked)) and r.status in (None, 401):
        flag = UNRESOLVED
    else:
        return None
    return c._replace(last=at, evidence=flag, count=c.count+1)


class OperationHistory(OpeningSeries):
    """Evaluate the same tree on one registered operation, not a row count."""
    def __init__(self, model, rules):
        super().__init__(model, rules)
        self._cycles = [None, None]
        self._started = [False, False]
        self._withdrawn = {}

    def _commit(self):
        grouped = [[], []]
        for raw, (_, _, row) in zip(self._raw, self._closed, strict=True):
            grouped[row[0]].append(raw)
        at = self.tracker.tick
        super()._commit()
        for lane, batch in enumerate(grouped):
            if not batch:
                continue
            c = self._cycles[lane]
            if not self._started[lane]:
                q = batch[0][0]
                self._started[lane] = True
                c = Cycle(q.before, q.service, at, at, FIRST)
            self._cycles[lane] = (extend_cycle(c, at, *batch[0])
                                  if c and len(batch) == 1 else None)

    def chain(self, at, q, receipts=(), *, notes=(), notice=None, change=None, proof=None):
        answer = super().chain(at, q, receipts, notes=notes, notice=notice,
                               change=change, proof=proof)
        if self.broken:
            return Prediction(ALL, ALL, ALL, NONE)
        base = answer.possible
        unchanged = Prediction(base, base, base, NONE)
        if notice is not None:
            self._cycles = [None, None]
        if change is not None:
            self._withdrawn[change.service] = max(change.ended,
                                                  self._withdrawn.get(change.service, -1))
        for lane, c in enumerate(self._cycles):
            if c and (self._withdrawn.get(c.service, -1) >= c.started
                      or any(s.reports & (2 if 0 <= c.opened <= s.issued else 1)
                             for s in self._slots[lane] if s.issued >= c.started)):
                self._cycles[lane] = None
        entry = self.tracker.live.get(q.before)
        if entry is None:
            return unchanged
        lane = entry[0]
        c = self._cycles[lane]
        if not c or c.opened < 0:
            return unchanged
        if (not entry[3] or c.service != q.service or c.key != q.before
                or q.method != 'GET' or q.kind != CATALOG or not 0 < at-c.last <= GAP
                or any(row[0] == lane for _, _, row in self._closed)):
            self._cycles[lane] = None
            return unchanged
        supported = base | 1
        grouped = supported
        if c.evidence != UNRESOLVED:
            opening = ((METHOD['POST'], 1, COUNT * c.service + OPEN),)
            reduced, _ = self.tracker.model.infer(opening, q.method, q.service, q.kind)
            if reduced == 1:
                grouped = reduced
        return Prediction(base, supported, grouped, c.evidence)
