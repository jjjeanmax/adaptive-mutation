"""Retrospective audit of the frozen SQLite generator. No network or new captures."""
from collections import Counter, defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys

SOURCE = Path(__file__).resolve().parents[1] / 'counter76'
PINS = {
    'trial.py': '084d0d65aa132f88c0fd0638d0813d837e317e644e15ee293e4c4ff5585b9d08',
    'counts.json': '4f8be0419f68f102053f9189af19f37700d2a8b5b3a9c010cbde8757ce0af6f2',
    'controls.json': 'd1f5bf6e5a539bb974a5f6b741fda0984d1488fadab8736bdb3f73b423604c8d',
    'PLAN.md': '44aaa56d1feaf3b8a513bb5205723992896b5be62dcc2b78ffd438e34a5eea93',
}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def replay():
    for name, pin in PINS.items():
        check(sha256((SOURCE / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == pin, name)
    sys.path.insert(0, str(SOURCE))
    import trial
    main = json.loads((SOURCE / 'counts.json').read_bytes())
    extra = json.loads((SOURCE / 'controls.json').read_bytes())
    check(trial.trial() == {**main, **extra, 'groups': main['groups'] | extra['groups']},
          'published totals and both prediction digests')
    return trial


def signature(v):
    # Replace only the opaque batch number, keeping *all* references and other fields.
    item = json.loads(json.dumps(v))
    refs = item['keys'] + item['frame']['attempts'] + [r['attempt'] for r in item['receipts']]
    check(len({ref[0] for ref in refs}) == 1, 'batch')
    for ref in refs:
        ref[0] = '*'
    return json.dumps(item, sort_keys=True)


def readings(v):
    # This independent calculation is for the frozen input alphabet only.
    f, lane, units = v['frame'], v['lane'], v['units']
    r = v['receipts']
    check([s['attempt'] for s in r] == v['keys'] and {s['unit'] for s in r} == set(units)
          and all(s['revision'] == 2 for s in r), 'receipt scope')
    receipt = r[lane]['unit']
    samples = f['samples']
    if not (len(samples) == 3 and f['complete'] and f['attempts'] == v['keys']
            and f['revision'] == 2 and f['units'] == units and samples[-1][1] == [0, 0]
            and f['received'] < v['tick'] < samples[0][0] + 250_000_000):
        return None, None
    check(samples[0][1] == [1, 1] and f['arrivals'] == f['cancellations'] == [[0, 0]]*2, 'stock')
    cut, pending = samples[1]
    if sum(pending) != 1:
        return None, None
    windows = f['windows']
    early = min(range(2), key=lambda i: windows[i][0])
    guess = units[pending.index(0) ^ (early != lane)]
    # The first reservation can belong to either job whose interval intersects
    # the first half, provided the other can reserve after the cut.
    candidates = [i for i in range(2) if windows[i][0] < cut < windows[1-i][1]]
    if len(candidates) != 1:
        return None, guess
    observed = units[pending.index(0) ^ (candidates[0] != lane)]
    return (observed if receipt == observed else None), guess


def bounds(cells):
    # Each mixed cell has equal multiplicities of q0 and exactly one other label.
    totals = sum(cells.values(), Counter())
    caps = {p: n//20 for p, n in totals.items()}
    for c in cells.values():
        check(len(c) == 1 or (len(c) == 2 and 'q0' in c and c['q0'] == min(c.values()) == max(c.values())),
              'mixed groups must tie')
    pure = sum(sum(c.values()) for c in cells.values() if len(c) == 1)
    # Construct a rule attaining the error budget using only two-row cells.
    used = Counter()
    for c in cells.values():
        if len(c) == 2 and c['q0'] == 1:
            other = next(q for q in c if q != 'q0')
            if used[other] < caps[other]:
                used[other] += 1
            elif used['q0'] < caps['q0']:
                used['q0'] += 1
    check(dict(used) == caps, 'unattained budget')
    return dict(n=sum(totals.values()), groups=len(cells), pure=pure,
                unrestricted=sum(max(c.values()) for c in cells.values()),
                at_most_five_percent=pure + sum(used.values()))


def audit():
    trial = replay()
    rows, counts = [], defaultdict(Counter)
    cells, full = defaultdict(Counter), defaultdict(Counter)
    with closing(sqlite3.connect(':memory:')) as db, closing(sqlite3.connect(':memory:')) as truth:
        for visible, meta in trial.frames(db, truth):
            rows.append((signature(visible), readings(visible), visible['lane'], visible['destination'], meta))
        # Only now read the reference. The other lane never contributes a second observation.
        for sig, (match, guess), lane, dest, (batch, mode, fault, wrong) in rows:
            unit, kind = truth.execute('select unit,function from orders where batch=? and job=?',
                                       (batch, lane)).fetchone()
            phase = 'q0' if unit == dest else f'q{kind}'
            full[sig][phase] += 1
            if fault in ('clean', 'swap'):
                cells[sig][phase] += 1
                if mode == 'overlap':
                    check(guess is not None, 'order shortcut missing')
                    counts['early/'+fault]['correct' if guess == unit else 'wrong'] += 1
            result = 'unknown' if match is None else 'correct' if match == unit else 'excluded'
            counts['all'][result] += 1
            counts[phase][result] += 1
            if fault == 'clean' or not wrong:
                counts['max_one_fault'][result] += 1
            if not (fault == 'swap' and wrong):
                counts['no_double_swap'][result] += 1
            if batch in (216, 4540, 326, 2368):
                check(rows[batch][0] == sig and phase == ('q3' if batch in (216, 326) else 'q0'),
                      'reference example')
    check(rows[216][0] == rows[4540][0] and rows[326][0] == rows[2368][0], 'twins')
    check(counts['all'] == dict(unknown=4800, correct=160, excluded=160)
          and counts['max_one_fault'] == dict(unknown=2720, correct=160)
          and counts['no_double_swap'] == dict(unknown=4640, correct=160)
          and counts['early/clean'] == dict(correct=160) and counts['early/swap'] == dict(wrong=160),
          'recount')
    subset, whole = bounds(cells), bounds(full)
    check(subset == dict(n=1280, groups=560, pure=0, unrestricted=640, at_most_five_percent=62)
          and whole == dict(n=5120, groups=3680, pure=2400, unrestricted=3760, at_most_five_percent=2653),
          'empirical ceilings')
    return dict(joint_check=dict(counts), clean_swap_bounds=subset, all_bounds=whole)


if __name__ == '__main__':
    print(json.dumps(audit(), sort_keys=True, indent=2))
