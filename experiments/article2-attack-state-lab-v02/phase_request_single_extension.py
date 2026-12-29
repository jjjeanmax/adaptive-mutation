"""Passive diagnostic 317B. The third output illustrates recursive carry-over.

One owner and a complete serial dispatch stream with unique call tokens, stable
per-job keys and trusted receipt binding are required. No operational actions.
"""
from typing import NamedTuple

from phase_request_history import key
from phase_request_two_lines import GAP
from phase_request_worker_history import Call, Result, Seen

SURVEY = 1 << 3
EXPANDED = 1 | SURVEY | (1 << 4)


class Prediction(NamedTuple):
    base: int
    once: int
    feedback: int


class Previous(NamedTuple):
    token: str
    time: int
    service: int
    direct: bool
    confirmed: bool = False


class SingleExtension:
    """Keep only an immediately preceding eligible call on either line."""

    def __init__(self):
        self.now = -1
        self.last = {}
        self.touched = set()
        self.pending = None
        self.stopped = False

    def _stop(self):
        self.stopped = True
        self.last.clear()
        self.pending = None

    def issue(self, mask, at, q, receipts=(), *, changed=False):
        if type(mask) is not int or not 1 <= mask <= 63:
            self._stop()
            raise ValueError('invalid phase set')
        base = Prediction(mask, mask, mask)
        if self.stopped:
            return base
        if (self.pending is not None or type(at) is not int or at < 0 or at < self.now
                or type(q) is not Call or not key(q.token) or not key(q.before)
                or type(q.service) is not int or q.service < 0
                or type(q.kind) is not int or not 0 <= q.kind <= 6
                or q.method not in ('GET', 'POST') or type(receipts) is not tuple
                or type(changed) is not bool or (at == self.now and (changed or receipts))):
            self._stop()
            return base
        if at != self.now:
            self.touched.clear()
        self.now = at
        if changed:
            self.last.clear()
        for ack in receipts:
            if (type(ack) is not Seen or not key(ack.token) or not key(ack.after)
                    or type(ack.stamp) is not int or not 0 <= ack.stamp < at):
                self._stop()
                return base
            for line, item in self.last.items():
                if ack.token == item.token:
                    if line != ack.after or ack.stamp < item.time or item.confirmed:
                        self._stop()
                        return base
                    self.last[line] = item._replace(confirmed=True)
        prev = self.last.pop(q.before, None)
        read = q.kind == 2 and q.method == 'GET' and q.before not in self.touched
        self.touched.add(q.before)
        if (read and mask == EXPANDED and prev and prev.confirmed
                and prev.service == q.service and 0 < at - prev.time <= GAP
                and prev.token != q.token):
            base = Prediction(mask, SURVEY if prev.direct else mask, SURVEY)
        self.pending = q, read, base
        return base

    def close(self, result):
        if self.pending is None or type(result) is not Result:
            self._stop()
            return
        q, read, answer = self.pending
        self.pending = None
        if (q.token != result.token or not key(result.after)
                or result.after in self.last or len(self.last) >= 2):
            self._stop()
            return
        if (read and result.after == q.before and type(result.status) is int
                and result.status == 200 and result.joined is False and answer.feedback == SURVEY):
            self.last[q.before] = Previous(q.token, self.now, q.service, answer.base == SURVEY)
