"""Protocol replay of all real group shapes, with deterministic late answers.

This is not a timing run. Simulate an absent delivery by not probing before
the commit. Compare both proposed masks after close with the timed archive.
"""
from collections import Counter
import json
from pathlib import Path
import sys
import score253
from live253 import x, HERE, check, MODES, digest, GRANT

OUT = HERE/'account253.json'


class Clock:
    def __init__(self):
        self.tick = 100
    def __call__(self):
        self.tick += 1
        return self.tick


def account(model, data, frozen):
    from phase_request_accounted_receiver import AccountedReceiver
    seats, batches = data
    ops = (object(), object())
    clock = Clock()
    reader = AccountedReceiver(seats, model, ops, 2, (GRANT, GRANT), GRANT, clock=clock)
    counts = Counter()
    try:
        for i, ((events, group, close), (_, _, saved)) in enumerate(zip(
                batches, frozen, strict=True)):
            tick = events[-1]['at']
            samples = [(reader.frames[k], ops[k], tick-1) for k in group]
            job = reader.submit(events, samples, clock())
            calls = events[-1]['calls']
            tokens = [c['token'] for c in calls]
            extra = 'local_foreign'
            while extra in tokens:
                extra += '_'
            k = group[0]
            try:
                reader.record(job, extra, reader.frames[k], ops[k], 42)
            except ValueError:
                counts['foreign_rejected'] += 1
            else:
                raise AssertionError('foreign count')
            order = list(range(len(group)))
            if i % 2:
                order.reverse()
            for index in order:
                k = group[index]
                if index == order[-1]:
                    try:
                        reader.finish(job, close)
                    except ValueError:
                        counts['incomplete_rejected'] += 1
                    else:
                        raise AssertionError('missing count')
                result = reader.record(job, tokens[index], reader.frames[k], ops[k], 1)
                check(not result.accepted and result.pair == x.UNKNOWN and result.checked == -1)
                counts['missing'] += 1
            answers, _ = reader.finish(job, close)
            for k, answer, row in zip(group, answers, saved, strict=True):
                check([k, *answer[:3], answer[3]-tick] == row[:5])
                counts['unchanged'] += 1
        check(reader.totals() == {(-1, x.UNKNOWN): counts['missing']})
        return counts
    finally:
        reader.close()


def verify(root):
    from phase_request_compact_tree import CompactModel
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    archive = score253.sealed()['records']
    counts = {mode: Counter() for mode in MODES}
    for i, rec in enumerate(x.past.u.h.old.h.f.m.source(root)):
        for mode in MODES:
            data = x.past.u.h.inputs(rec, i, mode)
            counts[mode].update(account(model, data, archive[f'{i}/{mode}/0/4096/serial'][0]))
    for row in counts.values():
        check(row['missing']==row['unchanged']==6088)
        check(row['foreign_rejected']==row['incomplete_rejected']==5120)
    return dict(counts=counts, measured_latency=None, phase_accuracy=None,
                records=digest(score253.x.OUT),
                module=digest(x.LAB/'phase_request_accounted_receiver.py'))


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(score253.s.s.r.verify_or_write(OUT, verify(Path(sys.argv[1])), len(sys.argv)==3))
