"""Retrospective empirical limit for deterministic rules using only visible change histories."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import scope137b as base


def bounds():
    source = base.read('scope137b_result')
    raw = (base.v.ROOT / 'index.json').read_bytes()
    base.check(base.v.sha256(raw).hexdigest() == base.v.INDEX == source['index'])
    index = json.loads(raw)
    cells = defaultdict(Counter)
    shared = defaultdict(Counter)
    for mode in base.v.MODES:
        records = base.capture(mode, index)
        base.check(base.v.sha256(base.pack([r[2:4] for r in records.values()])).hexdigest()
                   == source['sealed'][mode])
        for job in base.rows(mode, 'truth', index):
            past = ()
            last = -1
            for i, label in enumerate(job['bits']):
                key = job['session'], job['tasks'][i%2], 1+i//2
                record = records[key]
                base.check(record[6] > last and record[1] == i%2)
                last = record[6]
                past += (record[2],)
                cells[past][label] += 1
                if mode == 'shared':
                    shared[past][label] += 1
    base.check(len(cells) == 120)
    base.check(set(shared) == {(0,)*n for n in range(1,5)})
    base.check(all(z == {0:27,3:27,5:27} for z in shared.values()))
    by_step = []
    for n in range(1,5):
        groups = [z for h,z in cells.items() if len(h) == n]
        by_step.append(dict(groups=len(groups), total=sum(z.total() for z in groups),
                            max_single=sum(max(z.values()) for z in groups),
                            unique_rows=sum(z.total() for z in groups if len(z) == 1)))
    return dict(by_step=by_step, shared=[shared[(0,)*n] for n in range(1,5)],
                max_single=sum(row['max_single'] for row in by_step),
                source=base.digest(base.HERE / 'scope137b_result.json'),
                script=base.digest(Path(__file__)))


if __name__ == '__main__':
    data = bounds()
    print(data['by_step'], data['max_single'])
    base.save('bound137b_result', data, sys.argv[1:])
