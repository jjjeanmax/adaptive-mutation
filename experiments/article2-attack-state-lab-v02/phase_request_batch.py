"""Evaluate simultaneous requests against one prior state, before reconciliation.

The first time is diagnostic only. No caller receives a partial group.
As in DirectHistory the only admissible origin is a local SourceChoice result.
"""
from phase_request_direct import DirectHistory, adjusted, predict
from phase_request_worker_history import Call, Seen, GAP, key, operation
from phase_request_task_intake import UNKNOWN


class BatchHistory(DirectHistory):
    def _bind(self, at, calls, receipts):
        """Check the whole group before computing even the first prediction."""
        if (self.broken or self.pending or type(at) is not int or at <= self.tick
                or len(calls) > 4096 or type(receipts) is not tuple):
            self._stop()
        for r in receipts:
            if (type(r) is not Seen or not key(r.token) or not key(r.after)
                    or type(r.stamp) is not int or not 0 <= r.stamp < at):
                self._stop()
            entry = self.live.get(r.after)
            if (entry is not None and r.token == entry[1] and r.stamp >= entry[2]
                    and not entry[3]):
                self.live[r.after] = (*entry[:3], True)
        lanes = []
        complete = True
        count = [0, 0]
        verb = [None, None]
        for q in calls:
            if (type(q) is not Call or not key(q.token) or q.token in self.seen
                    or not key(q.before) or q.before in self.retired
                    or not operation(q.method, q.service, q.kind)):
                self._stop()
            self.seen.add(q.token)
            e = self.live.get(q.before)
            if e is None:
                complete = False
                lanes.append(-1)
                continue
            k = e[0]
            lanes.append(k if e[3] else -1)
            if not count[k]:
                verb[k] = q.method
            elif verb[k] != q.method:
                verb[k] = None
            count[k] += 1
        self.tick, self.pending = at, calls
        return lanes, complete, count, verb

    def batch(self, kept, at, calls, receipts, verified, notice, change, reverse, clock):
        """Return pairs in input order and the time of the first calculation.

        Without a fast path only the time of full readiness is observable.
        Caller substitutes the group timestamp when the second value is None.
        """
        if (type(calls) is not tuple or len(calls) < 2 or notice is not None
                or type(verified) is not tuple or len(verified) != len(calls)):
            return predict(self, kept, at, calls, receipts, verified, notice, change), None
        lanes, complete, count, verb = self._bind(at, calls, receipts)
        n = len(calls)
        answers = [UNKNOWN] * n
        first = n-1 if reverse else 0
        for j in (range(n-1, -1, -1) if reverse else range(n)):
            lane, proof, q = lanes[j], verified[j], calls[j]
            # With simultaneous requests an inconsistent proof cannot be
            # repaired by selecting the other history. An absent proof carries
            # no such contradiction. Keep the original receipt semantics.
            mismatch = type(proof) is int and proof in (0, 1) and proof != lane
            if lane >= 0 and not mismatch and self.last[lane] >= 0:
                past, span, transfer = self._view(q, lane, at)
                if at - self.last[lane] > GAP:
                    past = ()
                if not complete or verb[lane] is None:
                    span = None
                pair = self._infer(q, past, span, transfer and complete and count[lane] == 1)
                answers[j] = adjusted(pair, q, at, proof, kept, change)
            if j == first:
                ready = clock()
        return tuple(answers), ready
