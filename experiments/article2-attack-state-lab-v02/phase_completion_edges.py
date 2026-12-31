"""Passive diagnostic for an explicitly bounded sequential workflow.

Only for a single task. Do not assign an intent or authorize a change from
these hints. The assumed workload bounds are not portable to other systems.
"""
from typing import NamedTuple


class Hint(NamedTuple):
    count: int | None
    bounded: int | None


EMPTY = Hint(None, None)


class Tail:
    """Response prefix and wait boundaries, all in monotonic nanoseconds."""

    def __init__(self):
        self.state = "start"
        self.last = self.woke = self.mark = self.at = self.n = 0
        self.upper = self.origin = self.begin = self.end = 0
        self.sent = False

    def _stop(self):
        self.state = "unknown"

    def response(self, op, status, edge, returned):
        if self.state == "unknown":
            return
        if not (self.last < edge <= returned) or status is None:
            self._stop()
            return
        self.last = returned
        if self.state in ("start", "registry", "failed"):
            if op == "G" and status == 200 and self.state != "failed":
                self.origin = returned
                self.state = "registry"
            elif op == "O" and self.state != "start":
                if status == 401:
                    self.state = "failed"
                elif self.state == "failed" and status == 200:
                    # Final O passed a dwell check before its request edge.
                    self.upper = 11 * (edge - self.origin)
                    self.origin = returned
                    self.state = "opened"
                else:
                    self._stop()
            elif self.state != "registry" or op not in ("D","C","X") or status in (0,409):
                self._stop()
            return
        if status != 200:
            self._stop()
            return
        if self.state == "handoff":
            if op != "J":
                self._stop()
                return
            self.n += 1
            self.state = "paired"
            return
        if not self.woke:
            self._stop()
            return
        if self.state == "objects" and op == "C":
            self.at = self.woke
            self.n += 1
            self.end = edge
            self.state = "received"
        elif op == "H" and self.state in ("objects", "relays"):
            if self.state == "objects":
                if self.n < 3:
                    self._stop()
                    return
                # Only the first H proves the last C completed the stage.
                self.upper = min(self.upper, 11 * (self.end - self.origin))
                self.n = 0
                self.sent = False
                self.begin = self.mark
            self.at = self.woke
            self.state = "handoff"
        else:
            self._stop()
        self.woke = 0

    def wait(self, entered):
        if entered <= self.last:
            self._stop()
        self.last = entered
        self.mark = entered
        if self.state == "opened":
            self.begin = entered
            self.state = "objects"
            return EMPTY
        if self.state not in ("received", "paired"):
            if self.state in ("handoff","objects","relays"):
                self._stop()
            return EMPTY
        item = self.state == "received"
        self.state = "objects" if item else "relays"
        mask = 16 if item else 32
        # The wake was before the client's next dwell test. The mark was
        # after its transition. These two substitutions shorten the gap.
        due = (not self.sent and self.n >= 5 and
               9 * (self.at - self.begin - 1000) >= self.upper)
        self.sent |= due
        return Hint(mask if self.n == 5 else None, mask if due else None)

    def resume(self, wake):
        if wake < self.last:
            self._stop()
        self.last = wake
        self.woke = wake
