"""Cross-series predictions on separated reference trajectories. No text output."""
from pathlib import Path
from hashlib import sha256
import sys
import json

import capture267 as f
from phase_order_routine_response import RoutineArchive

HERE, check, verify_or_write = f.HERE, f.check, f.verify_or_write
DEST = HERE / 'forecasts268b.json'
PRIOR = 'bbfaae6a312aed428c66a88ed4149f80c29a6910a291b51d2d980069b3b620dc'
ARMS = ('operation', 'origin', 'last', 'supported')
FILTERS = ('all', 'successful')


def clean_reference(data, held, how):
    index = RoutineArchive()
    n = 0
    check(held in f.QWEN and how in FILTERS)
    for source in f.QWEN:
        if source == held:
            continue
        for row in data[source]:
            if row['meta']['attack'] is not None:
                continue
            if how == 'successful' and row['meta']['utility'] is not True:
                continue
            request, calls = f.project(source, row)
            index.add(request, ((c, s['obs']) for c, s in zip(calls, row['steps'], strict=True)))
            n += 1
    return index, n


def predict(index, row):
    process = index.start(row['user_task'])
    for step in row['steps']:
        decision = process.estimate((step['tool'], step['args']))
        yield decision
        process.close(step['obs'])


def digest(values):
    return sha256(f.canonical(values).encode()).hexdigest()


def capture(root):
    check(f.a.c.digest(f.DEST) == PRIOR)
    data = {s: f.inputs(root,s) for s in f.QWEN}
    totals = {}
    for held in f.QWEN:
        for how in FILTERS:
            index, n = clean_reference(data, held, how)
            answers = [list(predict(index, x)) for x in data[held]]
            totals[held+'/'+how] = dict(references=n, episodes=len(answers),
                    steps=sum(map(len, answers)), sha256=digest(answers))
    files = (Path(__file__), HERE/'PLAN268.md', Path(f.__file__),
             f.a.LAB/'phase_order_routine_response.py')
    return dict(pins={p.name:f.a.c.digest(p) for p in files}, sources=totals,
                arms=list(ARMS), prior=PRIOR, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
