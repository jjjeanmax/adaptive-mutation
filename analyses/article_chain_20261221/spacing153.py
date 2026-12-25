"""Post-hoc sensitivity to spacing, using registered costs, not wall-clock arrivals.

Each archive timestamp starts a group of reads simultaneously. Service
durations are taken from the local trace. A serial receiver processes events
in order of notification within the group. It cannot update the history until
all operations in that group have ended. It cannot serve the next group until
that update ends. No network, contention, or clock-error simulation.
"""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import score153t as scoring
from score138 import reference, matching
from timed153 import check, digest, read, save, HERE, p
from score147 import eligibility, pairs

SCALES = (1, 10, 50, 100)


def queue(ticks, tape, side, scale):
    free = 0
    prev = None
    out = []
    late = Counter()
    for tick, indices in groupby(range(len(ticks)),key=ticks.__getitem__):
        batch = list(indices)
        start = tick // scale
        costs = [tape[j][1][side] for j in batch]
        check(len(set(costs))==1 and (prev is not None or not costs[0]))
        free += costs[0]
        if prev is not None:
            check(tick > prev)
            late.update(intervals=1, update_exceeds_spacing=int(costs[0] >= start-prev//scale),
                        worker_not_free=int(free>start))
        prev = tick
        busy = free
        end = 0
        flags = {}
        for j in sorted(batch,key=lambda j:tape[j][2+side][4]):
            row = tape[j][2+side]
            arrival, accept, done = row[4],row[6],row[7]
            extra = max(0,busy-(start+arrival))
            busy = start+accept+extra
            end = max(end, start+done)
            flags[j] = eligibility(row,extra)
            late.update(n=1, waiting=int(extra>0), expired=int(extra+accept>=250_000_000))
            late['worst_wait_ns'] = max(late['worst_wait_ns'],extra)
        free = max(end,busy)
        out.extend(flags[j] for j in batch)
    check(len(ticks)==len(out)==len(tape))
    return out,late


def post(root):
    p.provenance(root)
    check(digest(HERE/'times153.json')==scoring.TIME and
          digest(HERE/'sealed153.json')==scoring.timed.PIN)
    timing, seal = read('times153'), read('sealed153')
    groups, waits, cases = (defaultdict(Counter) for _ in range(3))
    for i, record in enumerate(p.m.source(root)):
        ticks = [row[0] for row in p.m.incoming(record)]
        refs = reference(record)
        matches = list(matching(refs,False))
        lanes = 'two' if len({r[2] for r in refs})==2 else 'one'
        for n, mode in scoring.timed.CELLS:
            epoch = f'{n}/{mode}/'
            tape = p.unpack(timing['batches'].pop(epoch+str(i)))
            rows = p.unpack(seal['cases'][f'r08b/{mode}/{i}']['masks'])
            masks = [(x,y)[j] if j is not None else 63 for x,y,j in rows]
            for side, kind in enumerate(('direct','ready')):
                prev = None
                for factor in SCALES:
                    key = f'{epoch}{lanes}/{kind}/{factor}'
                    flags, counts = queue(ticks, tape, side, factor)
                    if prev is not None:
                        check(all(not x[1] or y[1] for x,y in zip(flags,prev,strict=True)))
                    prev = flags
                    waits[key]['worst_wait_ns'] = max(waits[key]['worst_wait_ns'],counts.pop('worst_wait_ns'))
                    waits[key].update(counts)
                    for ref, m, ok in zip(refs,masks,flags,strict=True):
                        q = ref[3]
                        for part in ('all',f'q{q}'):
                            groups[key+'/'+part].update(n=1, strict=int(ok[1] and m==1<<q))
                    pairs(cases,key,matches,masks,flags)
    check(not timing['batches'])
    return dict(pins=[scoring.TIME, scoring.timed.PIN],groups=groups,waits=waits,pairs=cases,
                measured_arrival_stream=False)


if __name__ == '__main__':
    save('spacing153', post(Path(sys.argv[1])),sys.argv[2:])
