"""Validate each recorded group and both ordinary control deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys

import capture167t as c
from capture167t import check, digest, read, save, HERE, MODES, NAMES, SIZES, cap
from score164b import validate
from score165 import classify
from score138 import reference, matching

TIME = '6290be08d8607505e20fffc43fccac0b3903c0f19d6c025bb13e210907907116'


def summary(seq):
    times = sorted(seq)
    n = len(times)
    return dict(n=n, middle=times[(n-1)//2:n//2+1], p95=times[(95*n-1)//100], peak=times[-1])


def audit(group, arms, expected):
    check(len(arms) == 4 and len(expected) == len(group))
    for mode, arm in enumerate(arms):
        validate(arm, 3 if mode in (1, 2) else 0, expected)
        meta, rows = arm
        check(len(rows) == len(group) and meta[3] >= 0)
        if mode in (1, 2):
            check(meta[0] >= meta[1])
            for obs, mask in zip(rows, expected, strict=True):
                check(not obs[11] or mask == obs[10])


def add(cell, receipt, q, first, second):
    hits = classify(receipt, q, first, second)
    cell.update(n=1, correct=int(receipt[10] == 1 << q and receipt[11]),
                excluded=int(not receipt[10] & (1 << q)), present=receipt[11],
                primary=int(hits[0]), second=int(hits[1]), both=int(hits[2]))
    return hits


def score(root):
    check(digest(HERE / 'times167t.json') == TIME and digest(HERE / 'sealed167.json') == c.PIN)
    x, predictions = read('times167t'), read('sealed167')
    check(x['pins'] == c.pins() and x['forecasts'] == c.PIN and x['seed'] == c.SEED)
    check(x['sqlite'] == c.SOURCES and tuple(x['names']) == NAMES and
          x['dll'] == read('times165')['dll'] and predictions['pins'] == cap.pins())
    rng = Random(c.SEED)
    scores, pairs, elapsed, gaps, outcomes = (defaultdict(Counter) for _ in range(5))
    raw = defaultdict(list)
    per_run = defaultdict(Counter)
    count = 0
    for i, record in enumerate(c.model.b.m.source(root)):
        groups = cap.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        matches = list(matching(refs, False))
        for case in MODES:
            _, *trace = predictions['entries'][f'r08b/{i}'][1][case]
            expected = cap.recover(trace,3)[2]
            check(len(refs) == len(expected))
            for n in SIZES:
                tag = f'{case}/{n}'
                archived = c.p.p.unpack(x['batches'].pop(f'{tag}/{i}'))
                result = {mode: [] for mode in (1, 2)}
                for step, ((tick, g), (order, arms)) in enumerate(zip(groups, archived, strict=True)):
                    sequence = list(range(4))
                    rng.shuffle(sequence)
                    check(sequence == order)
                    audit(g, arms, tuple(expected[j] for j, _, _ in g))
                    count += len(g)*4
                    for mode in (1, 2):
                        k = tag + '/' + NAMES[mode]
                        meta, rows = arms[mode]
                        issued, decoded, _, _, _, before, closed = meta
                        for metric, delta in [('issue',issued-decoded),('commit',closed-before),
                                              ('cycle',closed)]:
                            raw[k+'/'+metric].append(delta)
                        if step + 1 < len(groups):
                            interval = groups[step+1][0] - tick
                            gaps[k].update(n=1, overrun=int(closed>interval))
                        for j, ((idx, _, _), obs) in enumerate(zip(g, rows, strict=True)):
                            check(idx == len(result[mode]))
                            q = refs[idx][3]
                            controls = (arms[0][1][j], arms[3][1][j])
                            hits = add(scores[k+'/all'], obs, q, *controls)
                            add(scores[k+f'/q{q}'], obs, q, *controls)
                            result[mode].append(hits)
                            per_run[k+f'/{i}'].update(n=1,primary=int(hits[0]),both=int(hits[2]))
                for mode, decisions in result.items():
                    check(len(decisions) == len(refs))
                    for q, left, right in matches:
                        check(refs[left][3] == 0 and refs[right][3] == q)
                        cell = pairs[tag+'/'+NAMES[mode]]
                        cell['n'] += 1
                        for j, key in enumerate(('primary', 'second', 'both')):
                            cell[key] += int(decisions[left][j] and decisions[right][j])
                for a, b in zip(result[1], result[2], strict=True):
                    outcomes[tag].update(gain=int(b[0] and not a[0]), loss=int(a[0] and not b[0]))
    check(not x['batches'] and count == 146112)
    for k, values in raw.items():
        check(len(values) == 5120)
        elapsed[k] = summary(values)
    criteria, gains = {}, {}
    for case in MODES:
        for n in SIZES:
            tag = f'{case}/{n}'
            for mode in (1, 2):
                k = tag+'/'+NAMES[mode]
                check(scores[k+'/all']['n'] == 6088 and pairs[k]['n'] == 328 and gaps[k]['n'] == 5108)
                by_phase = [scores[k+f'/q{q}'] for q in range(6)]
                criteria[k] = all(t['n'] and 5*t['primary']>=4*t['n'] and
                                  20*t['excluded']<=t['n'] for t in by_phase)
            delta = [scores[tag+f'/prepared/q{q}']['primary'] -
                     scores[tag+f'/direct/q{q}']['primary'] for q in range(6)]
            check(sum(delta) == outcomes[tag]['gain']-outcomes[tag]['loss'])
            gains[tag] = dict(by_phase=delta, improved=min(delta)>=0 and sum(delta)>0)
    return dict(time=TIME, forecasts=c.PIN, n=count, scores=scores, pairs=pairs,
                ns=elapsed, overrun=gaps, changes=outcomes, gains=gains,
                criteria=criteria, per_run=per_run)


if __name__ == '__main__':
    save('score167t', score(Path(sys.argv[1])), sys.argv[2:])
