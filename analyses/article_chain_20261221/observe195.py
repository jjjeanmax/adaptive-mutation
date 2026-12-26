"""Shadow transition estimates over the 194 stream, without early object replies.

python -B -E -S observe195.py CLOCK_ERROR_NS < REQUESTS > ESTIMATES
The original mask is retained. 'candidate' is a diagnostic only. This profile
has its own output schema. No old profile seal, timing or controller applies.
"""
from collections import defaultdict
import json
import sys

import observe194 as base
from observe186 import wire, require
from phase_request_change import ChangeObserver, RULES, Estimate


class Tasks(base.Tasks):
    def __init__(self, u):
        super().__init__(u)
        self.observers = {}
        self.current = {}

    def retire(self, scope):
        self.observers.pop(scope, None)
        super().retire(scope)

    def group(self, at, calls, assignments, bits):
        output = super().group(at, calls, assignments, bits)
        self.current = {}
        self.pending = defaultdict(list)
        for c in calls:
            rid = c.query.request
            if rid in output:
                self.pending[c.scope].append((rid, c.query.before))
            else:
                # A missing assignment breaks continuity of the issued sequence.
                self.observers.pop(c.scope, None)
        for scope, rows in self.pending.items():
            state = self.observers.setdefault(scope, ChangeObserver())
            replies = state.begin(at, tuple(rows), bytes(output[r] for r,_ in rows),
                                  complete=True)
            require(state.valid)
            for (rid,_), reply in zip(rows, replies, strict=True):
                self.current[rid] = reply
        return output

    def close(self, calls, links, at, delivered, late):
        super().close(calls, links, at, delivered, late)
        for scope, rows in self.pending.items():
            if scope in self.states:
                require(self.observers[scope].close(tuple(links[r] for r,_ in rows),
                                                    verified=True))
        self.current = {}
        self.pending = {}


def run(source, sink, u):
    state = Tasks(u)

    class Output:
        def write(self, text):
            row = json.loads(text)
            item = state.current.get(row['request'], Estimate())
            require(item.raw == row['mask'] and row['bound'] == (row['request'] in state.current))
            row.update(candidate=item.phases, conflict=item.conflict, changes={
                k: value._asdict() if value else None
                for k, value in zip(RULES, item.signals, strict=True)})
            sink.write(json.dumps(row, sort_keys=True, separators=(',',':'))+'\n')

        def flush(self):
            sink.flush()

    return base.old.run(source, Output(), u, task_type=lambda _:state)


if __name__ == '__main__':
    run(sys.stdin.buffer, sys.stdout, int(sys.argv[1]))
