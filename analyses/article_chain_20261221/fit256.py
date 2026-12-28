"""Train only the attribution term. Frozen 222 already supplies phase scores."""
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path
import sys

import fit222 as h
from fit222 import a, check, HERE, verify_or_write, MODEL, MODES
from phase_request_return_rank import (Histories, Phase, options, margins, quantile,
                                       SCALE)

OUT = HERE/'model256.json'


def frames(events, i, mode):
    tracker = Histories()
    losses = iter(a.ARCH.m.losses(sys.maxsize, mode.removeprefix('both_'), i))
    for at, j, data, status in events:
        if j is None:
            check(tracker.returned(at, data, status))
            continue
        verb, site, kind = data
        lost = next(losses)
        if lost and mode.startswith('both_'):
            kind = 0
        states = tracker.issue(at, verb, site, kind)
        check(states)
        yield j, (states, at, verb, site, kind)
        check(tracker.close(None if lost else status))
    check(tracker.reason is None)


def fit(folder):
    import sklearn
    table = Counter()
    n = 0
    for i, rec in enumerate(a.source(folder, 'train')):
        labels = a.ARCH.p.targets(rec)
        events = list(h.timed(rec))
        for mode in MODES:
            for j, frame in frames(events, i, mode):
                n += 1
                lane = labels[j][0]
                if lane is None:
                    continue
                good = {(s[lane], s[1-lane]) for s in options(*frame)
                        if s[lane] is not None}
                check(good)
                weight = Fraction(1, len(good))
                for x, y in good:
                    if y is not None:
                        table[x+y, 1] += weight
                        table[y+x, 0] += weight
    check(n == a.N['train']*len(MODES))
    learned = h.previous.fit(table, 2)
    print('training', n, len(table), len(learned), flush=True)
    model = Phase(json.loads(MODEL.read_bytes()), learned)
    cuts = [[-1]*6 for _ in range(2)]
    support = [0]*6
    m = 0
    for i, rec in enumerate(a.source(folder, 'validation')):
        labels = a.ARCH.p.targets(rec)
        events = list(h.timed(rec))
        for mode in MODES:
            buckets = [[[] for _ in range(6)] for _ in range(2)]
            for j, frame in frames(events, i, mode):
                m += 1
                lane, q = labels[j]
                if lane is None:
                    continue
                target = q if lane else 0
                x = options(*frame)
                for k in (0, 1):
                    scores = model.scores(x, frame[-1], bool(k))
                    buckets[k][target].append(margins(scores)[target])
            for q in range(6):
                if buckets[0][q]:
                    support[q] += 1
                    for k in (0, 1):
                        cuts[k][q] = max(cuts[k][q], quantile(buckets[k][q]))
    check(m == a.N['validation']*len(MODES))
    limits = [[v if v >= 0 else SCALE for v in group] for group in cuts]
    return dict(model222=a.c.digest(MODEL), owner=learned, cuts=limits, groups=support,
                source_rows=dict(train=n, validation=m), sklearn=sklearn.__version__,
                modes=MODES, script=a.c.digest(Path(__file__)),
                inference=a.c.digest(a.LAB/'phase_request_return_rank.py'))


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    result = fit(Path(sys.argv[1]))
    print(result['cuts'], result['groups'], verify_or_write(OUT, result, len(sys.argv) == 3))
