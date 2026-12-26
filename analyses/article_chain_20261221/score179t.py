"""Audit one randomized delivery experiment. Never merge repeated executions."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
import capture179t as run
from capture179t import HERE, a, c, check, digest, save, PIN, flatten, SEED, PROJECT, ARMS
from score177 import (add, absolute, bounds, compare, durations, matching, METHODS,
                      readings, reference, summary)
from score176u import separate

TIME = '9e09b0ccde92cd6bfb5e43f367722a855204738eecd8d69721f0d2769413267b'
QUALITY = 'c9f316a9f9d4c8ce069cc6e9e9ca0ec9ce071a93ad1be9c064c6869dc3d79329'


def decode(order, arms, back, expected, rng):
    planned = list(ARMS)
    rng.shuffle(planned)
    check(order == planned and len(arms) == 4 and len(back) == 2)
    first, original, fast, second = arms
    for arm in (first, second):
        a.validate(arm, 0, (63,)*len(expected))
    decoded = []
    for triple, returned in zip((original, fast), back, strict=True):
        columns = separate(triple)
        for col, values in zip(columns, zip(*expected, strict=True), strict=True):
            a.validate(col, 2, values, returned)
        decoded.append((triple[0], returned, columns))
    return first[1], second[1], decoded


def verified(capture=run, filename="times179", seal=TIME):
    check(digest(HERE/(filename+'.json')) == seal)
    doc, forecasts = c.read(filename), capture.forecasts()
    check(doc['forecasts'] == PIN and doc['pins'] == capture.pins() and doc['seed'] == capture.SEED)
    check(tuple(doc['arms']) == ARMS and doc['sqlite'] == a.SOURCES
          and tuple(doc['names']) == PROJECT and doc['dll'] == run.worker.LIBRARY)
    rng, groups, count = Random(capture.SEED), 0, 0
    for i in range(12):
        for mode in c.MODES:
            n, expected = run.expected(forecasts, i, mode)
            lost = tuple(c.r.losses(len(expected), mode, i))
            check(sum(lost) == n)
            for size in a.SIZES:
                tag = f'{mode}/{size}'
                key = f'{tag}/{i}'
                check(doc['issued_hash'].pop(key) == [sha256(flatten(expected)).hexdigest()]*2)
                pos, tape = 0, []
                for order, arms, back in a.c.p.p.unpack(doc['batches'].pop(key)):
                    end = pos+len(arms[0][1])
                    tape.append(decode(order, arms, back, expected[pos:end], rng))
                    groups += 1
                    count += 4*(end-pos)
                    pos = end
                check(pos == len(expected))
                yield i, tag, lost, expected, tape
    check(groups == 30720 and count == 146112 and not doc['batches'] and not doc['issued_hash'])


def report(root, capture=run, filename="times179", seal=TIME):
    check(digest(HERE/'score179.json') == QUALITY)
    audit = c.read('score179')
    check(audit['seal'] == PIN)
    a.c.p.p.provenance(root)
    records = iter(c.model.b.m.source(root))
    scores, joint, changes, runs, windows, gaps = (defaultdict(Counter) for _ in range(6))
    times = defaultdict(list)
    last = -1
    for i, tag, lost, expected, tape in verified(capture, filename, seal):
        if i != last:
            check(i == last+1)
            last, rec = i, next(records)
            groups, refs = c.r.batches(c.model.b.m.incoming(rec)), reference(rec)
            matches = list(matching(refs, False))
        flags = []
        check(len(refs) == len(expected))
        for step, ((tick, batch), (first, second, messages)) in enumerate(zip(groups,tape,strict=True)):
            remaining = groups[step+1][0]-tick if step+1 < len(groups) else None
            durations(tag, messages, times, gaps, remaining)
            check(len(first) == len(batch))
            for j, (index, _, _) in enumerate(batch):
                check(index == len(flags))
                q = refs[index][3]
                labels = ('all', f'q{q}', 'missing' if lost[index] else 'visible',
                          'edge' if refs[index][5] else 'interior')
                x, y = first[j][7], second[j][7]
                flags.append({})
                for method, (_, _, cols) in zip(METHODS, messages, strict=True):
                    window = bounds(cols[0][1][j], x, y)
                    windows[f'{tag}/{method}'].update(window)
                    for pos, (name, answer) in enumerate(zip(PROJECT, expected[index], strict=True)):
                        key = f'{tag}/{name}/{method}'
                        hits, counts = readings(cols[pos][1][j], q, x, y, answer)
                        flags[-1][name,method] = hits
                        for label in labels:
                            cell = scores[f'{key}/{label}']
                            add(cell, hits)
                            cell.update(counts)
                        add(runs[f'{key}/{i}'], hits)
                        if name != 'repeat':
                            compare(changes[key],flags[-1]['repeat',method][1],hits[1])
                for name in PROJECT:
                    compare(changes[f'{tag}/{name}/timing'], *(flags[-1][name,m][1] for m in METHODS))
        for q, left, right in matches:
            check(refs[left][3] == 0 and refs[right][3] == q)
            for name in PROJECT:
                for method in METHODS:
                    hits = tuple(x and y for x,y in zip(flags[left][name,method],
                                                       flags[right][name,method],strict=True))
                    for label in ('all', f'q{q}'):
                        add(joint[f'{tag}/{name}/{method}/{label}'], hits)
    check(next(records,None) is None and all(len(v) == 5120 for v in times.values()))
    check(all(v['n'] == 5108 for v in gaps.values()))
    for key, cell in scores.items():
        mode, size, name, method, label = key.split('/')
        if label == 'all' or label.startswith('q'):
            ref = audit['scores'][f'r08b/{mode}/{name}'][label]
            check(cell['issue_right'] == ref['right'] and cell['issue_excluded'] == ref['excluded']
                  and cell['issue_false_quiet'] == ref['false_quiet'] and cell['n'] == ref['total'])
        if label == 'all':
            check(cell['delivered'] == windows[f'{mode}/{size}/{method}']['delivered'])
    criteria = {}
    for mode in c.MODES:
        for size in a.SIZES:
            for name in PROJECT:
                path = f'{mode}/{size}/{name}'
                keys = [f'{path}/{method}' for method in METHODS]
                cells = [[scores[k+f'/q{q}'] for q in range(6)] for k in keys]
                delta = [y['primary']-x['primary'] for x,y in zip(*cells, strict=True)]
                left, right = (joint[k+'/all'] for k in keys)
                check(left['n'] == right['n'] == 328)
                harm = {field: scores[keys[1]+'/all'][field]-scores[keys[0]+'/all'][field]
                        for field in ('timely_exclusions','timely_false_quiet')}
                pair = right['primary']-left['primary']
                criteria[path] = dict(thresholds=[absolute(group) for group in cells],
                                      delta=delta, pair=pair, harm=harm,
                                      relative=min(delta)>0 and pair>0 and max(harm.values())<=0)
    return dict(time=seal, quality=QUALITY, n=146112, scores=scores, joint=joint,
                per_run=runs, changes=changes, gaps=gaps, windows=windows,
                ns={k:summary(v) for k,v in times.items()}, criteria=criteria,
                corporate_validation=None)


if __name__ == '__main__':
    save('score179t', report(Path(sys.argv[1])), sys.argv[2:])
