"""Passive single missing intake, trusted server skeleton, no labels in replay."""
from itertools import groupby
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture161 as model
from capture161t import SEAL
from prepare135 import HERE, check, digest, read, save
from score138 import reference
from phase_request_series_boundary import History
from phase_request_history import ALL


def replay(groups, original, fitted):
    # Simulate each omission separately. Only its affected lineage needs replay.
    for i, group in enumerate(groups):
        if len(group) < 2:
            continue
        for position, lost, _ in group:
            prefix = set()
            key = lost.query.before
            yield 'missing', position, ALL, False
            for j, call, _ in group:
                if j != position:
                    yield 'peer', j, original[j], False
            h = History()
            runs, last = 0, None
            for k in range(i, len(groups)):
                current = groups[k]
                affected = []
                if k > i:
                    for j, call, _ in current:
                        if call.query.before != key:
                            continue
                        value = ALL
                        n = runs + int(last != call.query.method)
                        if n >= 4:
                            state = h.append(call)
                            obj = call.service, call.query.resource
                            value = fitted.infer(state, True)
                            if obj not in prefix:
                                value |= fitted.infer(state, False)
                            if not state.state.diverse:
                                value = ALL
                        yield 'after', j, value, k == i+1
                while True:
                    matched = [(j, x, link) for j, x, link in current if x.query.before == key]
                    affected.extend(matched)
                    targets = {link.after for _, _, link in matched if link.after != key}
                    if not targets:
                        break
                    check(len(targets) == 1)
                    key, = targets
                for j, call, _ in affected:
                    if j != position:
                        prefix.add((call.service, call.query.resource))
                if not affected:
                    continue
                if k == i or len(affected) > 1:
                    h = History()
                    runs, last = 0, None
                else:
                    call = affected[0][1]
                    runs += int(last != call.query.method)
                    last = call.query.method
                    h = h.append(call)


def run(root):
    check(digest(HERE/'sealed161.json') == SEAL)
    seal = read('sealed161')
    fitted = model.fitted()
    totals = defaultdict(Counter)
    scenarios = 0
    for i, record in enumerate(model.b.m.source(root)):
        raw = model.b.m.incoming(record)
        base = model.replay(fitted, raw)
        check(tuple(base) == model.prior.first.recover(seal['entries'][f'r08b/{i}'][1:], 2)[0])
        groups = [[(j, call, link) for j, (_, call, link) in g]
                  for _, g in groupby(enumerate(model.encoded(raw)), lambda pair:pair[1][0])]
        scenarios += sum(len(g) for g in groups if len(g) > 1)
        events = list(replay(groups, base, fitted[1]))
        refs = reference(record)
        for tag, j, answer, waiting in events:
            original = base[j]
            check(answer & original == original)
            q = refs[j][3]
            for label in ('all', f'q{q}'):
                c = totals[tag+'/'+label]
                c['n'] += 1
                for name, mask in [('intact', original), ('recovered', answer),
                                   ('stop', original if tag == 'peer' else ALL),
                                   ('late', answer if tag == 'missing' or waiting else original)]:
                    c[name+'_right'] += int(mask == 1 << q)
                    c[name+'_excluded'] += int(not mask & (1 << q))
                    c[name+'_same'] += int(mask == original)
    check(scenarios == totals['missing/all']['n'] == 1885)
    return dict(scenarios=scenarios, seal=SEAL, totals=totals, program=digest(Path(__file__)))


if __name__ == '__main__':
    save('gap165', run(Path(sys.argv[1])), sys.argv[2:])
