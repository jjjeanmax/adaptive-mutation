"""Forward replay of the archived cuts, with explicit per-archive column names."""
from hashlib import sha256
from pathlib import Path
import sys
import time

import measure134 as base
from measure134 import a, z, pack, sha, decode, encode, require, HERE, SHIFT, STEP, SIZES
from phase_run_support import RULES, SupportMonitor

FILES = ('measure134b.py', 'PLAN134B.md', 'pins134.json',
         '../../experiments/article2-attack-state-lab-v02/phase_run_support.py')


def names(archive):
    return ('strict',) if archive == 'r05' else base.NAMES[:4]


def pins(archive, mode):
    original = base.pins(archive, mode)
    stem = archive + '_' + mode + '134_trace'
    pin = z.read('pins134')[stem + '.json']
    require(sha(HERE / (stem + '.json')) == pin, 'prior tape seal')
    return dict(archive=archive, mode=mode, prior=pin, origin=original,
                inputs=list(names(archive)), outputs=list(RULES),
                files={x: sha(HERE / x) for x in FILES})


def inputs(folder, archive, mode, meta):
    prior = z.read(archive + '_' + mode + '134_trace')
    require(prior['meta'] == meta['origin'], 'prior metadata')
    col = len(meta['inputs']) + base.RULES.index('combined')
    for args, record in zip(base.inputs(folder, archive, mode), prior['runs'], strict=True):
        before, _ = base.restore(record, *args)
        require(all(len(r) == len(meta['inputs']) for r in args[1]), 'input columns')
        yield args, [r[col] for r in before]


def one(limits, data, codes):
    reader = SupportMonitor(tuple(limits))
    last = -1
    digest = sha256()
    out, elapsed = [], []
    for msg, row in zip(a.messages(data, SHIFT), codes, strict=True):
        start = time.perf_counter_ns()
        payload = pack([msg, row[-1]])
        (header, frame), strict = z.parse(payload)
        for event in header['events']:
            last = max(last, round(event['occurred_s'] * 1e9))
        tick = header['tick']
        recent = last >= 0 and last >= tick*STEP - 200000000
        values = reader.step(tick, frame, strict, available=all(header['sources'].values()),
                             recent=recent)
        reply = pack([header['session'], header['task'], tick, *values])
        got = z.parse(reply)
        require(got[:3] == [header['session'], header['task'], tick], 'binding')
        elapsed.append(time.perf_counter_ns() - start)
        out.append(got[3:])
        digest.update(payload)
        digest.update(reply)
    require(reader.valid, 'bad snapshot')
    raw = [digest.hexdigest(), encode(out), encode(elapsed)]
    return [*raw, sha256(pack(raw)).hexdigest()]


def restore(entry, args, expected):
    codes, times = base.restore(entry, *args)
    require([r[-len(RULES)] for r in codes] == expected, 'baseline drift')
    return codes, times


def measure(folder, archive, mode, write):
    path = HERE / (archive + '_' + mode + '134b_trace.json')
    meta = pins(archive, mode)
    before = None if write else z.read(path.stem)
    n = SIZES[archive][0]
    require(not write or not path.exists(), 'existing file')
    require(write or (before['meta'] == meta and len(before['runs']) == n), 'tape')
    out = []
    for args, expected in inputs(folder, archive, mode, meta):
        raw = one(meta['origin']['limits'], args[0], args[1])
        restore(raw, args, expected)
        if not write:
            saved = before['runs'][len(out)]
            restore(saved, args, expected)
            require(saved[:2] == raw[:2], 'prediction drift')
        out.append(raw)
    require(len(out) == n and pins(archive, mode) == meta, 'clock drift')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(meta=meta, runs=out)))
    print(path.name, sha(path), flush=True)


if __name__ == '__main__':
    folder, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'flags')
    for archive in SIZES:
        measure(Path(folder), archive, mode, bool(flags))
