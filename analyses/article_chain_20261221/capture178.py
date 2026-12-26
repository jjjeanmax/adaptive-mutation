"""Freeze passive range predictions before reading any scoring labels."""
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys

import capture177 as prev
import crossscore177 as cross
from capture177 import HERE, c, check, digest, save, source
from phase_request_ranges import Observer


NAMES = (*prev.PROJECT, 'range', 'active', 'refined')


def pins():
    paths = (Path(__file__), HERE/'PLAN178.md', c.model.LAB/'phase_request_ranges.py',
             HERE/'crossscore177.py', HERE/'cross177.py')
    return prev.pins() | {v.name: digest(v) for v in paths}


def replay(groups, lost, renamed=False):
    obs = Observer(*c.setup())
    tape = []
    for t, batch in groups:
        if renamed:
            t, batch = t + 1234567, c.rename(batch)
        calls = tuple(source.sensor(obs.windows, x) if j in lost else x for j, x, _ in batch)
        out = obs.begin(t, calls, complete=True)
        check(obs.valid and len(out) == len(calls))
        check(obs.finish(tuple(link for _, _, link in batch)))
        for (j, _, _), answer in sorted(zip(batch, out, strict=True)):
            check(j == len(tape))
            tape.append(answer)
    return tape


def compare(raw, i, primary=False):
    groups = c.r.batches(raw)
    output = {}
    for mode in c.MODES:
        lost = {j for j, v in enumerate(c.r.losses(len(raw), mode, i)) if v}
        tape = replay(groups, lost)
        check(len(tape) == len(raw))
        if primary:
            check(tape == replay(groups, lost, True))
        output[mode] = [len(lost), *c.model.stored(tape)]
    return output


def verify(doc):
    crossdata, root = cross.forecasts(), prev.forecasts()
    check(doc['pins'] == pins() and tuple(doc['names']) == NAMES and doc['parent'] == cross.PIN)
    check(doc['external'].keys() == crossdata['external'].keys())
    for name, records in doc['external'].items():
        for record, old in zip(records, crossdata['external'][name], strict=True):
            for mode in c.MODES:
                parity(record[mode], unpack(old[mode]))
    check(doc['entries'].keys() == {f'r08b/{i}' for i in range(12)} | crossdata['entries'].keys())
    for name, (missing, record) in doc['entries'].items():
        if name.startswith('r08b/'):
            check(not missing)
            for mode in c.MODES:
                parity(record[mode], prev.expected(root, int(name.split('/')[1]), mode))
        else:
            unbound, old = crossdata['entries'][name]
            check(unbound == missing)
            for mode in c.MODES:
                parity(record[mode], unpack(old[mode]))
    return doc


def unpack(entry):
    n, *trace = entry
    return n, zip(*c.recover(trace, 3), strict=True)


def parity(entry, expected):
    n, *trace = entry
    check(n == expected[0])
    for row, old in zip(zip(*c.recover(trace, len(NAMES)), strict=True), expected[1], strict=True):
        check(row[:3] == old)
        base, both, repeat, union, active, refined = row
        check(refined == (union if union.bit_count() == 1 and repeat & union else repeat))
        check(active == (refined if refined != 1 else repeat))
        if not n:
            check(len(set(row)) == 1)


def capture(folder, root, outside):
    manifest = pins()
    entries, extras = {}, defaultdict(list)
    with ProcessPoolExecutor(max_workers=6) as pool:
        for i, rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            entries[f'r08b/{i}'] = (0, pool.submit(compare, raw, i, True))
        for part in ('test', 'r06'):
            for i, rec in enumerate(c.model.partition(folder, part)):
                raw, _, missing = c.model.w.p.assigned(rec)
                entries[f'{part}/{i}'] = (missing, pool.submit(compare, raw, i))
        for part, seq in c.model.controls(outside):
            i = len(extras[part])
            extras[part].append(pool.submit(compare, c.model.external(seq), i))
        frozen = {k: [n, f.result()] for k, (n, f) in entries.items()}
        extra = {part: [f.result() for f in jobs] for part, jobs in extras.items()}
    return verify(dict(pins=manifest, parent=cross.PIN, names=NAMES, entries=frozen, external=extra))


if __name__ == '__main__':
    save('sealed178', capture(*map(Path, sys.argv[1:4])), sys.argv[4:])
