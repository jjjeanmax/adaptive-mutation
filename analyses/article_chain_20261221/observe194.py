"""Passive replay with the 186 wire format and mandatory object receipts for hints.

python -B -E -S observe194.py CLOCK_ERROR_NS < REQUESTS > ESTIMATES
This is a distinct diagnostic profile. Do not mix with pinned 186 transcripts.
"""
import sys

import observe186 as old
from phase_request_reconciled_hint import Stream


class Tasks(old.Tasks):
    def __init__(self, u, *, refresh=True):
        super().__init__(u)
        self.refresh = refresh

    def group(self, at, calls, assignments, bits):
        for c in calls:
            if c.scope not in self.retired and c.scope not in self.states:
                self.states[c.scope] = Stream(*self.model, old.base.LIMITS, refresh=self.refresh)
        return super().group(at, calls, assignments, bits)


def run(source, sink, u):
    return old.run(source, sink, u, task_type=Tasks)


if __name__ == '__main__':
    run(sys.stdin.buffer, sys.stdout, int(sys.argv[1]))
