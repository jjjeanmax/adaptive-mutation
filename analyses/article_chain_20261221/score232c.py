"""Audit the local counter writes against post-hoc numerical journals.
Re-evaluate the frozen 232B messages with no available positive witness.
"""
from collections import Counter, defaultdict
from itertools import product
import json
from random import Random
import sys

import score232b as prior
from score231b import HERE, LAB, SLA, check, digest, ordered, summary

sys.path.insert(0, str(LAB))
from phase_request_consumer232c import Report, Task, project


LOCK = 'c0f66c64d4942335aeea7adc3f57ab0a74b5e89d8b61548d8ded622db32d1ef0'
METHODS = ('literal', 'never', 'current', 'snapshot')


def load():
    src = HERE / 'records232c.json'
    check(digest(src) == LOCK)
    doc = json.loads(src.read_bytes())
    files = (HERE / 'PLAN232C.md', HERE / 'live232c.py', HERE / 'live231b.py',
             LAB / 'phase_request_nested_exit232b.py', LAB / 'phase_request_consumer232c.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    check(doc['pins'] == {p.name: digest(p) for p in files})
    return doc['rows']


def assess(out, phase, mask, completed, timely, occupied=False):
    check(mask in (8, 63))
    out.update(n=1, completed=int(completed), occupied=int(occupied),
               false_occupied=int(occupied and phase == 'finished'))
    if timely is not None:
        out.update(late=int(not timely))
    if phase == 'active':
        out.update(active=1, lost=int(mask == 63), false_end=int(completed),
                   retained=int(mask == 8))
        if timely is not None:
            out.update(preserved=int(mask == 8 and timely))
    elif phase == 'finished':
        out.update(finished=1, stale=int(mask == 8), unresolved=int(not completed))
    else:
        out.update(boundary=1)


def archive():
    src = prior.load()
    observed = prior.audit(src)
    check(observed == json.loads((HERE / 'score232b.json').read_bytes()))
    result = defaultdict(Counter)
    task = Task('numeric', 'opaque', 'generation', 'scope', 'mono', 'sum')
    for row in src:
        for stage in row['stages']:
            for slot in ('active', 'final'):
                status, mask, checked = stage[slot]
                value = project(Report(task, status, mask), task)
                # The worker journal is solely for scoring, never a live witness.
                phase = ('active' if checked < stage['child'][4] else
                         'finished' if checked > stage['child'][5] else 'boundary')
                for name, output in zip(METHODS[:3], (mask, 63, value.mask), strict=True):
                    confirmed = (value.status if name == 'current' else status) == 'completed'
                    for key in ('all', 'mode'+str(row['plan'][0])):
                        assess(result[key+'/'+name], phase, output, confirmed, None,
                               name == 'current' and value.status == 'occupied')
    return dict(result)


def audit(rows):
    schedule = list(product(range(4), range(2))) * 8
    Random(2323).shuffle(schedule)
    counts, ns = defaultdict(Counter), defaultdict(list)
    for row, pattern in zip(rows, schedule, strict=True):
        check(tuple(row['plan']) == pattern)
        mode, first = pattern
        snap = row['snap']
        check(len(row['work']) == len(row['base']) == 2)
        for i, job in enumerate(row['work']):
            start, reg, final, blocks, value, last, returned, total, parent = job
            seen, checked, state, old = row['base'][i]
            ordered(start, reg, seen, checked, snap,
                    snap if i == first else row['release'], final, last, returned)
            check(type(blocks) is int and blocks >= 2 and value == total == blocks * 32896)
            check(parent == 32896)
            check((state, old) == (('incomplete', 63) if mode == 3 else ('unknown', 8)))
        bins = [[0, 0] for _ in METHODS]
        cursor = snap
        for slot in ('middle', 'retry'):
            check(len(row[slot]) == 2)
            for i, entry in enumerate(row[slot]):
                before, after, masks, direct, frozen = entry
                ordered(cursor, before, after)
                cursor = after
                check(masks[0] == row['base'][i][3] and masks[1] == 63)
                for mask, label in ((masks[2], direct), (masks[3], frozen)):
                    check(label in ('occupied', 'unconfirmed', 'incomplete'))
                    check(mask == (8 if label == 'occupied' else 63))
                    if mode:
                        check(label == ('incomplete' if mode == 3 else 'unconfirmed'))
                reg, final, returned = (row['work'][i][j] for j in (1, 2, 6))
                phase = ('active' if reg < before and after < final else
                         'finished' if returned < before else 'boundary')
                ns[slot].append(after - snap)
                for j, (name, mask) in enumerate(zip(METHODS, masks, strict=True)):
                    bins[j][int(mask == 63)] += 1
                    for group in ('all', 'mode'+str(mode)):
                        # No completed status is available from the source here.
                        assess(counts[slot+'/'+group+'/'+name], phase, mask, False,
                               after - snap < SLA,
                               (direct if j == 2 else frozen if j == 3 else None) == 'occupied')
            if slot == 'middle':
                ordered(cursor, row['release'])
                cursor = row['release']
        check(bins == row['totals'])
    return dict(counts=dict(counts), ns={k: summary(v) for k, v in ns.items()},
                source=LOCK, script=digest(HERE / 'score232c.py'), archive=archive(),
                archive_source=prior.LOCK, sessions=len(rows), corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = audit(load())
    path = HERE / 'score232c.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n')
    check(result == json.loads(path.read_bytes()))
    print(digest(path))
