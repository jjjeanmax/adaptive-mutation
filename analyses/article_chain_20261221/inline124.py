"""Pair an inline receiver with a no-op on identical requests, in random order."""
import json
from pathlib import Path
from random import SystemRandom
import sys
from time import perf_counter_ns as clock

from collect124 import run_table, Invocation, estimate, current
from score_use124 import HERE, locked
from verify_use124 import validate


class Local:
    def __init__(self, owner, w, repeats, active):
        self.owner = owner
        self.w = w
        self.repeats = repeats
        self.active = active

    def send(self, packet):
        self.event = packet
        if self.active:
            self.received = clock()
            result = estimate(self.owner, self.w, self.repeats, packet, self.received)
            self.decision = clock()
            self.views = current(result, packet.cut, self.decision)


def paired(row, table, first):
    key = Invocation(*row['id'])
    entry = dict(call=key.call, first=first)
    for active in (first, 1-first):
        receiver = Local(key, row['w'], row['r'], active)
        _, start, end, out = run_table(table, row['w'], row['r'], row['shared'],
                                       row['q'], key, receiver)
        if (list(receiver.event.reads) != row['reads'] or receiver.event.key != key
                or out != row['out']):
            raise ValueError('workload changed')
        cut = receiver.event.cut
        if active:
            entry['active'] = [t-start for t in (cut, receiver.received, receiver.decision, end)]
            entry.update(receiver.views._asdict())
        else:
            entry['control'] = [cut-start, end-start]
    return entry


def collect(path):
    locked()
    rows = [json.loads(line) for line in (HERE/'use124.jsonl').read_bytes().splitlines()]
    tables = {n: tuple(bytes((17*i + 31*j + 7) % 251 for j in range(16))
                       for i in range(n)) for n in (4, 256)}
    rng = SystemRandom()
    rng.shuffle(rows)
    with path.open('x', encoding='utf-8', newline='\n') as dest:
        for row in rows:
            entry = paired(row, tables[row['n']], rng.randrange(2))
            text = json.dumps(entry, separators=(',', ':'))
            decoded = json.loads(text)
            validate(dict(row, t=[0]+entry['active'], phases=decoded['phases'],
                          union=decoded['union']))
            dest.write(text+'\n')


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
