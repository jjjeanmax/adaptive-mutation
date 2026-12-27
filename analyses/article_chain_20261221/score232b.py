"""Audit child and parent journals without importing a phase observer."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
import sys

from score231b import HERE, LAB, SLA, check, digest, ordered, summary

LOCK = '2da30c44373568f8ed5dd2b191589d697ac2e358d78ebc565c1ae06e512c1a04'


def load():
    src = HERE / 'records232b.json'
    check(digest(src) == LOCK)
    doc = json.loads(src.read_bytes())
    files = (HERE / 'PLAN232B.md', HERE / 'live232b.py', HERE / 'live231b.py',
             LAB / 'phase_request_nested_exit232b.py', LAB / 'phase_request_runtime_exit231b.py',
             LAB / 'phase_task_completion.py', LAB / 'phase_request_history.py')
    check(doc['pins'] == {p.name: digest(p) for p in files})
    return doc['rows']


def worker(record, fail, stop):
    thread, begin, blocks, value, final, last, result, joined = record
    ordered(begin, stop, final, last, joined)
    check(blocks >= 3 - fail and value == blocks * 32896)
    check(result == (-1 if fail else value))
    return thread, begin, final, last


def notice(note, i, j, last, checked):
    who, index, seen, processed, delivered = note
    check((who, index) == (i, j))
    if delivered is not None:
        ordered(last, seen, delivered, processed, checked)
    else:
        ordered(last, seen, processed, checked)
    return delivered


def audit(rows):
    schedule = list(product(range(4), range(2), range(2))) * 4
    Random(232).shuffle(schedule)
    counts, ns = defaultdict(Counter), defaultdict(list)
    for row, pattern in zip(rows, schedule, strict=True):
        check(tuple(row['plan']) == pattern)
        mode, *errors = pattern
        other, begin, _, last = worker(row['worker'], False, row['released'])
        cursor = begin
        for i, (s, fail) in enumerate(zip(row['stages'], errors, strict=True)):
            p, start, x, end, result, joined = s['parent']
            c, child, block, final = worker(s['child'], fail, s['sent'])
            check(sorted((p, c, other)) == [0, 1, 2] and x == result == 32896)
            check(s['duplicate'] == 0)
            ordered(cursor, start, child, s['bound'], s['before'][2], end, s['base_check'][2],
                    s['active'][2], s['sibling'][2], s['sent'], block, final, s['final'][2],
                    s['neighbor'][2], joined, s['child'][-1], row['released'])
            cursor = s['child'][-1]
            check(s['active'][2] < block and s['neighbor'][2] < row['worker'][4])
            base = notice(s['base'], i, 0, end, s['base_check'][2])
            check(base is not None and base < s['base_check'][2] < block)
            check(s['base_check'][:2] == ['completed', 63])
            check(notice(s['first'], i, 0, end, s['active'][2]) is None)
            for k in ('before', 'active', 'sibling', 'neighbor'):
                status, mask, _ = s[k]
                check((status, mask) in (('unknown', 8), ('incomplete', 63), ('completed', 63)))
                counts['check/'+k].update(n=1, early=int(status == 'completed'),
                                          incomplete=int(status == 'incomplete'))
            status, mask, at = s['final']
            check((status, mask) in (('unknown', 8), ('incomplete', 63), ('completed', 63)))
            early = any(s[k][0] == 'completed' for k in ('before', 'active'))
            done = status == 'completed'
            if s['terminal']:
                delivered = notice(s['terminal'], i, 1, final, at)
                check(mode < 2 and delivered is not None)
                check(not done or delivered < at)
            else:
                check(not done)
            dt = at - final
            timely = done and not early and 0 < dt < SLA
            for key in ('all', 'mode'+str(mode), 'generation'+str(i+1),
                        'failure' if fail else 'normal', 'mode'+str(mode)+'/failure'+str(fail)):
                counts[key].update(n=1, baseline_early=1, early=int(early), timely=int(timely),
                                   late=int(done and not early and not timely),
                                   incomplete=int(status == 'incomplete'), unknown=int(status == 'unknown'),
                                   observed_250ms=int(dt >= SLA))
                if done:
                    ns[key].append(dt)
        state, mask, at = row['check']
        delivered = notice(row['arrival'], 2, 0, last, at)
        check(delivered is not None and delivered < at and at <= row['worker'][-1])
        counts['neighbor'].update(n=1, timely=int((state, mask) == ('completed', 63)
                                                  and 0 < at-last < SLA))
    return dict(counts=dict(counts), ns={k: summary(v) for k, v in ns.items()},
                source=LOCK, script=digest(Path(__file__)), sessions=len(rows), corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = audit(load())
    path = HERE / 'score232b.json'
    if sys.argv[1:]:
        with path.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n')
    check(result == json.loads(path.read_bytes()))
    print(digest(path))
