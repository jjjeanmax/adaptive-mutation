"""Operation-only expansion on reserve decisions. Never change a primary answer."""
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture486a as prev
from capture486a import Observer, old, inputs, load, commit, seal_digest, require
from phase_reserve486e import Calibration, METHODS, DEPTH, ARCHIVES

PLANS = ('split', 'shared_split')
KEYS = tuple(f'{p}/{m}' for p in PLANS for m in METHODS)
SEAL = 'seal486e.json'
RESULT = 'results486e.json'


def fit():
    source, product, method, meta = prev.ref.fit()
    require(meta == load(prev.SEAL)['training'])
    cal = Calibration()
    records = Counter()
    for name, j, _, _, _, lines in old.read_set('validation'):
        cal.add(name, j, [[(op, q) for op, _, q in line] for line in lines])
        records[name] += 1
    require(records == {'r04': 12, 'r05': 36})
    guard = cal.freeze()
    tables = {name: dict(records=records[name], keys=len(data),
                         digest=seal_digest(sorted(data.items())))
              for name, data in zip(ARCHIVES, guard.tables, strict=True)}
    return (source, product, method), guard, dict(base=meta, depth=DEPTH, tables=tables)


def forecast(line, shift, models, guard):
    clean, both, shared = (Observer(*models) for _ in range(3))
    streams = [guard.stream() for _ in PLANS]
    control, out = bytearray(), bytearray()
    for i, (op, k) in enumerate(line):
        j = (i + shift) % 32
        primary = op if j >= 4 else None
        backup = op if j else None
        f, f1, f2 = clean.issue(i, op, op)
        p, m, s = both.issue(i, primary, op)
        p1, u, v = shared.issue(i, primary, backup)
        require(f == f1 == f2 and p == p1)
        require(s == (p if primary else m) and v == (p if primary else u))
        control.extend(f + p + m + s + u + v)
        for stream, message, (_, joint, simple) in zip(streams, (op, backup), (s, v), strict=True):
            masks = stream.issue(primary, message, joint, simple)
            require(masks[0] == joint and all(x & joint == joint for x in masks))
            if primary or not message:
                require(all(x == joint for x in masks))
            else:
                require(masks[1] == joint | simple)
            out.extend(masks)
        clean.finish(k)
        both.finish(k if primary else None)
        shared.finish(k if primary else None)
    return control.hex(), out.hex()


def capture(smoke):
    models, guard, training = fit()
    previous = load(prev.SEAL)
    require(previous['keys'] == list(prev.KEYS))
    docs, pins, prior, controls, old_pins = [], [], [], [], []
    for name, group, miss, shift, lines in islice(inputs(False), 3 if smoke else None):
        check, pair = [], []
        for line in lines:
            baseline, row = forecast(line, shift, models, guard)
            check.append(baseline)
            pair.append(row)
        control = (name, group, miss, shift, check)
        old_pins.append(seal_digest((control, lines)))
        controls.append(seal_digest(control))
        doc = (name, group, miss, shift, pair)
        docs.append(doc)
        pins.append(seal_digest((doc, lines)))
        prior.append(seal_digest(doc))
    require(len(docs) == (3 if smoke else 276))
    if not smoke:
        require(len(docs) == previous['blocks'] and
                seal_digest(controls) == previous['forecasts'] and
                seal_digest(old_pins) == previous['observations'])
    return docs, pins, prior, training


def record(blocks, src, per):
    valid = list(map(old.valid, per))
    for t, by_q in enumerate(per):
        base = valid[t - t % len(METHODS)]
        ok, six = valid[t], len(by_q) == 6
        possible = all(5 * d['missing'] <= d['n'] for d in by_q.values())
        require(not ok or possible)
        blocks[src + '/' + KEYS[t]].update(
            n=1, passed=int(ok), six=int(six), pass_six=int(six and ok),
            possible=int(possible), possible_six=int(six and possible),
            gained=int(ok and not base), lost=int(base and not ok))


def score(docs, prior):
    totals, blocks = defaultdict(Counter), defaultdict(Counter)
    bins = Counter()
    for doc, pin, case in zip(docs, prior, islice(inputs(True), len(docs)), strict=True):
        src, _, _, shift, lines = case
        require(doc[:4] == case[:4] and seal_digest(doc) == pin)
        per = [defaultdict(Counter) for _ in KEYS]
        counts = Counter()
        for side, (line, encoded) in enumerate(zip(lines, doc[4], strict=True)):
            raw = bytes.fromhex(encoded)
            require(len(raw) == len(line) * len(KEYS))
            for i, q in enumerate(line):
                j = (i + shift) % 32
                row = raw[i*len(KEYS):(i+1)*len(KEYS)]
                require(bool(row[0]) and bool(row[len(METHODS)]) == (j != 0))
                counts[q, row] += 1
                bins[src, tuple(prev.parts(side, line, i, j)), q, row] += 1
        for (q, row), n in counts.items():
            for mask, group_q in zip(row, per, strict=True):
                h, e, missing = prev.status(mask, 1 << q)
                group_q[q].update(n=n, correct=n*h, excluded=n*e, missing=n*missing)
        record(blocks, src, per)
    for (src, sections, q, row), n in bins.items():
        for t, key in enumerate(KEYS):
            mask, base = row[t], row[t - t % len(METHODS)]
            h, e, missing = prev.status(mask, 1 << q)
            h0, e0, miss0 = prev.status(base, 1 << q)
            require(base & mask == base and missing == miss0 and h <= h0 and e <= e0)
            width = mask.bit_count()
            counts = dict(n=n, h=n*h, e=n*e, missing=n*missing,
                          ambiguous=n*(width > 1), sizes=n*width, all_six=n*(width == 6),
                          changed=n*(mask != base), loss=n*(h0-h), fixed=n*(e0-e))
            for section in sections:
                totals[f'{src}/{key}/{section}'].update(counts)
            if not missing and 'hidden' in sections:
                totals[f'{src}/{key}/delivered'].update(counts)
    return dict(totals=totals, blocks=blocks)


def audit(doc):
    seal = doc['seal']
    require(seal == load(SEAL) and seal['blocks'] == 276 and seal['keys'] == list(KEYS))
    baseline = load(prev.RESULT)
    require(baseline['seal'] == load(prev.SEAL) and seal['training']['base'] == baseline['seal']['training'])
    totals, blocks = doc['totals'], doc['blocks']
    for src, n in (('r04', 24), ('r05', 36), ('r06', 216)):
        for key in KEYS:
            path = f'{src}/{key}'
            anchor = f'{src}/{key.split("/")[0]}/joint'
            block, old_block = blocks[path], baseline['blocks'][anchor]
            require(block['n'] == n and block['passed'] <= block['possible'] <= n)
            require(block['passed'] == old_block['passed'] + block['gained'] - block['lost'])
            for col in ('six', 'possible', 'possible_six'):
                require(block[col] == old_block[col])
            if path == anchor:
                require(block['pass_six'] == old_block['pass_six'] and not block['lost'])
            for col in ('n', 'h', 'e', 'missing', 'changed', 'fixed', 'loss'):
                total = totals[path+'/all'][col]
                for pieces in (('visible', 'hidden'), ('start', 'transition', 'ongoing'),
                               tuple(f'q{x}' for x in range(6))):
                    require(total == sum(totals.get(path+'/'+x, {}).get(col, 0) for x in pieces))
                if col not in ('n', 'missing'):
                    require(totals[path+'/delivered'][col] == totals[path+'/hidden'][col])
            require(totals[path+'/delivered']['n'] ==
                    totals[path+'/hidden']['n'] - totals[path+'/hidden']['missing'])
            require(not totals[path+'/visible']['changed'])
    for path, row in totals.items():
        src, plan, method, part = path.split('/')
        if part == 'delivered':
            continue
        base = baseline['totals'][f'{src}/{plan}/joint/{part}']
        require(row['n'] == base['n'] and row['missing'] == base['missing'])
        require(row['h'] + row['loss'] == base['h'] and row['e'] + row['fixed'] == base['e'])
        require(row['loss'] + row['fixed'] <= row['changed'] <= row['n'] - row['missing'])
        require(method != 'joint' or not row['changed'])


def main():
    require(sys.argv[1:] in (['--audit'], ['--collect'], ['--smoke'], ['--verify']))
    mode, result = sys.argv[1], HERE/RESULT
    if mode == '--audit':
        audit(load(RESULT))
        return
    create = mode == '--collect'
    if create:
        require(not result.exists() and not (HERE/SEAL).exists())
    docs, pins, prior, training = capture(mode == '--smoke')
    if mode == '--smoke':
        score(docs, prior)
        print('Technical check', len(pins))
        return
    meta = dict(keys=list(KEYS), training=training, forecasts=seal_digest(prior))
    seal = commit(pins, meta, SEAL) if create else load(SEAL)
    require(seal['observations'] == seal_digest(pins) and all(seal[k] == v for k,v in meta.items()))
    doc = dict(seal=seal, **score(docs, prior))
    audit(doc)
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    require(load(RESULT) == doc)
    print('486e matched 486a controls, reserve expansions and paired margins')


if __name__ == '__main__':
    main()
