"""Frozen replay without reference fields. Each trace starts with empty state."""
from hashlib import sha256
from pathlib import Path
from decimal import localcontext
import sys
import time

import score122 as q
from measure122 import HERE, sha, pack, encode, require, z, m
from phase_boundary import Boundary, NAMES

CONTROL = ('agree', 'renew', 'ten', 'fresh')
ALL = CONTROL + NAMES
FILES = ('PLAN127.md', 'measure127.py', 'score122.py', 'measure122.py',
         '../../experiments/article2-attack-state-lab-v02/phase_boundary.py',
         '../../experiments/article2-attack-state-lab-v02/phase_return_snapshot.py')


def pins(mode):
    source = mode + '122_trace.json'
    require(sha(HERE/source) == q.PINS[mode], 'parent trace')
    return {path: sha(HERE/path) for path in (source, *FILES)}


def unpack(item, calls, messages):
    rows, elapsed = m.decode(item[1]), m.decode(item[2])
    require(len(item[0]) == 64 and len(rows) == len(elapsed) == 477
            and all(type(t) is int and t > 0 for t in elapsed), 'timing')
    for row, base, msg in zip(rows, calls['fresh'], messages, strict=True):
        require(len(row) == len(NAMES) and all(type(k) is int and k in range(7) for k in row),
                'shape')
        both, pause, expiry = row
        _, _, frame, _, _, ok = msg
        source = base[4]
        if not ok:
            require(row == [6]*3, 'stale service')
        else:
            require(pause in (0, source) and expiry in (6, source) and
                    both == (0 if pause == 0 else expiry), 'composition')
            if not all(v is not None for v in frame['parts']):
                require(row == [source]*3, 'dropped watermark')
    return rows, elapsed


def process(calls, messages):
    tracker = Boundary()
    rows, elapsed = [], []
    digest = sha256()
    for msg, call in zip(messages, calls['fresh'], strict=True):
        tick, batch, frame, _, _, ok = msg
        start = time.perf_counter_ns()
        payload = pack([tick, batch, frame, call[4], ok])
        codes = tracker.step(*z.parse(payload))
        reply = pack(codes)
        require(z.parse(reply) == codes, 'response')
        elapsed.append(time.perf_counter_ns()-start)
        digest.update(payload)
        digest.update(reply)
        rows.append(codes)
    require(tracker.valid and tracker.previous == 480, 'stream')
    return [digest.hexdigest(), encode(rows), encode(elapsed)]


def replay(root, mode, write):
    path = HERE/(mode+'127_trace.json')
    require(mode in m.MODES and not (write and path.exists()), 'destination')
    meta = dict(mode=mode, files=pins(mode), names=list(NAMES))
    stored = None if write else z.read(path.stem)
    require(write or all(stored[k] == v for k, v in meta.items())
            and len(stored['runs']) == 216, 'inputs')
    data, _ = q.restore(root, mode)
    out = []
    for i, ((r, calls, _), (same, _, _, messages, _)) in enumerate(
            zip(q.repeated(data, 0), data, strict=True)):
        require(r is same, 'order')
        item = process(calls, messages)
        unpack(item, calls, messages)
        if not write:
            saved = stored['runs'][i]
            require(saved[:2] == item[:2], 'prediction drift')
            unpack(saved, calls, messages)
        out.append(item)
    require(len(out) == 216 and meta['files'] == pins(mode), 'population')
    if write:
        with path.open('xb') as file:
            file.write(pack(dict(meta, runs=out)))
    print(mode, sha(path), flush=True)


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'flags')
    with localcontext() as ctx:
        ctx.prec = 60
        replay(Path(root), mode, bool(flags))
