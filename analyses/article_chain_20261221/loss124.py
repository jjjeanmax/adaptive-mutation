"""Offline sensitivity to dropping one extraction without a missing-packet flag."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from collect124 import Invocation, Observation, estimate
from phase_use import with_one_loss
from score_use124 import HERE, locked


def remove_one(row):
    # Reconstruct possible losses from the actual processing, never from a
    # prediction. A cached calculation did not extract a second projection.
    w, q = row['w'], row['q']
    widths = {w}
    if q and not (row['shared'] and (w == 16 or w == 4 and q == 3)):
        widths.add(4 if q == 3 else 16)
    for width in sorted(widths):
        yield tuple(c - int(j == 15 if width == 1 else j < width)
                    for j, c in enumerate(row['reads']))


def decide(row, readings, variant):
    key = Invocation(*row['id'])
    args = (key, row['w'], row['r'], Observation(key, readings, 0, True), 0)
    if variant == 'full':
        return estimate(*args).phases
    return with_one_loss(*args)


def evaluate(rows):
    results = defaultdict(Counter)
    for row in rows:
        q = row['q']
        cases = {'original':[tuple(row['reads'])], 'dropped':list(remove_one(row))}
        for case, values in cases.items():
            for method in ('full', 'robust'):
                outcomes = [decide(row, counts, method) for counts in values]
                if case == 'original' and method == 'full' and list(outcomes[0]) != row['phases']:
                    raise ValueError('baseline changed')
                counts = Counter(calls=1, packets=len(outcomes),
                                 exact=sum(answer == (q,) for answer in outcomes),
                                 ambiguous=sum(len(answer) > 1 for answer in outcomes),
                                 excluded=sum(q not in answer for answer in outcomes),
                                 any_exclusion=int(any(q not in answer for answer in outcomes)),
                                 all_exact=int(all(answer == (q,) for answer in outcomes)))
                for label in ('all', f'q{q}'):
                    results[f'{method}_{case}_{label}'].update(counts)
    return dict(results)


def report():
    locked()
    return evaluate(json.loads(line) for line in (HERE/'use124.jsonl').read_bytes().splitlines())


if __name__ == '__main__':
    data = report()
    if sys.argv[1:] == ['--verify']:
        if data != json.loads((HERE/'loss124_result.json').read_text(encoding='utf-8')):
            raise ValueError('loss sensitivity changed')
        print('checked',data['robust_dropped_all']['packets'],'loss cases')
    else:
        print(json.dumps(data, sort_keys=True, indent=2))
