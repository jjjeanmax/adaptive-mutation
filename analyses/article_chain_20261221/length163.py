"""Passive length check from PLAN163, relative to every frozen 161 prediction."""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import sys

import capture161 as model
from capture161t import SEAL
import reference_order146 as chronology
from prepare135 import HERE, LAB, read, digest, save, partition, check
from score138 import reference, matching
from phase_request_run_length import Observer


def replay(fitted, raw, reverse=False):
    obs = Observer(*fitted)
    values = []
    for tick, items in groupby(model.encoded(raw), lambda row: row[0]):
        g = tuple(items)
        if reverse:
            g = g[::-1]
        answer = obs.begin(tick, tuple(x[1] for x in g), complete=True)
        check(obs.finish(tuple(x[2] for x in g)) and obs.valid)
        values.extend(answer[::-1] if reverse else answer)
    return values


def calibrate(fitted, folder):
    lengths = defaultdict(list)
    used = missing = 0
    for run in partition(folder, 'train'):
        rows, labels, lost = model.w.p.assigned(run)
        missing += lost
        used += len(rows)
        for value, q in zip(replay(fitted, rows), labels, strict=True):
            if q and value.original == 1 << q:
                lengths[q].append(value.longest)
    check(used == 24434 and set(lengths) == set(range(1, 6)))
    detail, limits = {}, []
    for q in range(1, 6):
        seq = sorted(lengths[q])
        rank = (9 * len(seq) + 9) // 10
        limit = seq[rank-1]
        limits.append(limit)
        detail[f'q{q}'] = dict(n=len(seq), rank=rank, limit=limit,
                               at_limit=seq.count(limit), above=sum(x > limit for x in seq))
    return tuple(limits), dict(used=used, unbound=missing, correct_active=detail)


def tally(out, original, widened, q):
    target = 1 << q
    check(original & widened == original and (original == widened or
          (original > 1 and original.bit_count() == 1 and widened.bit_count() >= 2)))
    for k in ('all', f'q{q}'):
        row = out[k]
        row['total'] += 1
        row['changed'] += int(widened != original)
        for value, prefix in ((original, 'base_'), (widened, 'wide_')):
            row[prefix+'right'] += int(value == target)
            row[prefix+'excluded'] += int(not value & target)
            row[prefix+'unknown'] += int(value != target and bool(value & target))


def score(folder, root):
    check(digest(HERE/'sealed161.json') == SEAL)
    seal, scored = read('sealed161'), read('score161')
    check(scored['seal'] == SEAL and tuple(seal['names']) == model.NAMES and
          seal['model'] == digest(HERE/'model161.json'))
    chronology.provenance(root)
    fitted = model.fitted()
    limits, training = calibrate(fitted, folder)
    results, pairs = defaultdict(lambda: defaultdict(Counter)), defaultdict(Counter)
    unbound = Counter()
    for part in ('test', 'r06', 'r08b'):
        runs = model.b.m.source(root) if part == 'r08b' else partition(folder, part)
        for i, record in enumerate(runs):
            if part == 'r08b':
                rows, lost = model.b.m.incoming(record), 0
            else:
                rows, labels, lost = model.w.p.assigned(record)
            unbound[part] += lost
            inferred = replay(fitted, rows)
            original = tuple(x.original for x in inferred)
            widened = tuple(x.widened(limits) for x in inferred)
            n, *entry = seal['entries'].pop(f'{part}/{i}')
            check(n == lost and model.prior.first.recover(entry, len(model.NAMES))[0] == original)
            if part != 'r08b':
                for a, b, q in zip(original, widened, labels, strict=True):
                    tally(results[part], a, b, q)
                continue
            check(inferred == replay(fitted, rows, reverse=True))
            refs = reference(record)
            order = chronology.ordering(record)
            for a, b, ref, tag in zip(original, widened, refs, order, strict=True):
                q = ref[3]
                ordered = ref[4] if tag == 'before' else q
                tally(results['r08b'], a, b, q)
                tally(results['order'], a, b, ordered)
                if ref[5]:
                    tally(results['ties'], a, b, q)
                    tally(results['ties_order'], a, b, ordered)
                else:
                    check(ordered == q)
                    tally(results['outside'], a, b, q)
            for q, left, right in matching(refs, False):
                for k in ('all', f'q{q}'):
                    pairs[k]['n'] += 1
                    for name, masks in (('base', original), ('wide', widened)):
                        pairs[k][name] += int(masks[left] == 1 and masks[right] == 1 << q)
    check(not seal['entries'] and unbound == scored['unknown'])
    for source in ('test', 'r06', 'r08b', 'order'):
        expected = scored['results'][source+'/repeat']
        check(set(results[source]) == set(expected))
        for phase, counts in results[source].items():
            check(counts['total'] == expected[phase]['total'] and all(
                counts['base_'+k] == expected[phase][k] for k in ('right', 'excluded', 'unknown')))
    for phase, counts in pairs.items():
        expected = scored['pairs']['repeat'][phase]
        check(counts['n'] == expected['n'] and counts['base'] == expected['right'])
    for section in results.values():
        for row in section.values():
            check(all(row['total'] == sum(row[p+k] for k in ('right', 'excluded', 'unknown'))
                      for p in ('base_', 'wide_')))
    paths = (Path(__file__), LAB/'phase_request_run_length.py', HERE/'PLAN163.md',
             HERE/'score161.json', HERE/'reference_order146.py')
    return dict(pins={p.name:digest(p) for p in paths}, seal=SEAL, training=training,
                unbound=unbound, results=results, primary_pairs=pairs)


if __name__ == '__main__':
    save('length163', score(*map(Path, sys.argv[1:3])), sys.argv[3:])
