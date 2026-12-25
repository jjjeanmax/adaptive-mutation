"""Fit on r05 only. The client assignment is reconstructed for development only."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import prepare135 as p
from prepare135 import check, save, HERE, LAB, digest, pack, read
from phase_request_history import Query, Completion, Histories, predict, MIN_SUPPORT, ALL

MODEL = 'history138'


def examples(folder, split):
    check(split in ('train','validation'))
    for run in p.partition(folder, split):
        lineage = Histories('lineage')
        targets = p.targets(run)
        objects = {}
        for at, i, e in p.events(run):
            if i not in targets or targets[i][0] is None:
                continue
            actor, phase = targets[i]
            key = e['target'], e['path']
            q = Query(str(i), str(actor), objects.setdefault(key,len(objects)),e['method'])
            t = round(at * 1e9)
            x = lineage.snapshot(t, q)
            check(x is not None)
            yield x, phase if actor else 0
            lineage.commit(t, (Completion(q,q.before,e['status']),), complete=True)
            check(lineage.valid)


def fit(folder):
    hist = [defaultdict(Counter) for _ in range(6)]
    population = Counter()
    for x, label in examples(folder,'train'):
        population[label] += 1
        for group, k in zip(hist,x,strict=True):
            group[k][label] += 1
    table = [{k:tuple(v[i] for i in range(6)) for k,v in level.items()
              if v.total() >= MIN_SUPPORT} for level in hist]
    cells = Counter()
    for x,y in examples(folder,'validation'):
        pred = predict(table,0,x)
        counts = pred.counts
        conf = 1_000_000*max(counts)//sum(counts) if counts else -1
        cells[y,pred.phases,conf] += 1
    for cutoff in list(range(500000,1000001,10000))+[1000001]:
        score = [[0,0,0] for _ in range(6)]
        for (y, mask, conf), n in cells.items():
            score[y][0] += n
            if conf >= cutoff and mask != ALL:
                score[y][1 if mask == 1 << y else 2] += n
        if all(n > 0 and err*20 <= n for n,ok,err in score):
            break
    check(population.total()==24434 and all(population[i] for i in range(6)))
    return dict(train=[population[i] for i in range(6)], validation=score,
                revision=p.ref.ARCHIVES['r05'][1], cutoff=cutoff,
                table=[sorted(t.items()) for t in table],
                files={x.name:digest(x) for x in (Path(__file__),HERE/'PLAN138.md',
                       LAB/'phase_request_history.py',HERE/'prepare135.py',HERE/'ownership108.py')})


def decode(spec):
    return [{p.freeze(k):tuple(counts) for k,counts in rows} for rows in spec['table']]


if __name__ == '__main__':
    data = fit(Path(sys.argv[1]))
    print(data['train'], data['validation'], data['cutoff'])
    save(MODEL,data,sys.argv[2:])
