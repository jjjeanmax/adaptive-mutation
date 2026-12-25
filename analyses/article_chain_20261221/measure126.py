"""Freeze predictions, quantized confidence and time for each replay before pairing."""
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import time
import fit126 as f
import score122 as q
from measure122 import HERE, sha, pack, encode, require, z, m
from phase_tempo import Estimator, Tempo, NAMES

CONTROL = ('agree', 'renew', 'ten', 'fresh')
ALL = CONTROL + NAMES
WEIGHTS = 'd7c5123892be833681e88d88e0a96d3a04900ffac9c4332aad61c7690bdded1b'


def pins(mode):
    source = mode + '122_trace.json'
    require(sha(HERE/source) == q.PINS[mode] and sha(f.DEST) == WEIGHTS, 'inputs')
    return {path: sha(HERE/path) for path in
            (source, 'measure126.py', 'score122.py', f.DEST.name, *f.FILES)}


def model():
    data = z.read(f.DEST.stem)
    require(sha(f.DEST) == WEIGHTS and data['files'] == f.pins(), 'fit drift')
    return Estimator(data['models'])


def process(engine, clients, calls, messages):
    slots, widths = f.sources(clients)
    state = Tempo()
    rows, elapsed = [], []
    digest = sha256()
    for msg, call in zip(messages, calls['fresh'], strict=True):
        tick, batch, frame, _, _, ok = msg
        start = time.perf_counter_ns()
        delays = f.delivered(slots, widths, frame)
        payload = pack([tick, batch, frame, delays, ok, call[4]])
        choices, p = engine.step(state, *z.parse(payload))
        top = p.index(max(p)) if p else 6
        row = [*choices, top, round(1000*p[top]) if p else 0]
        reply = pack(row)
        require(z.parse(reply) == row, 'delivery')
        elapsed.append(time.perf_counter_ns()-start)
        digest.update(payload)
        digest.update(reply)
        rows.append(row)
    require(state.valid and state.tick == 480, 'invalid input')
    return [digest.hexdigest(), encode(rows), encode(elapsed)]


def unpack(item):
    rows, elapsed = m.decode(item[1]), m.decode(item[2])
    require(len(item[0]) == 64 and len(rows) == len(elapsed) == 477
            and all(type(t) is int and t > 0 for t in elapsed), 'timing')
    for row in rows:
        require(len(row) == 5 and all(type(k) is int and 0 <= k <= 6 for k in row[:4])
                and type(row[4]) is int and 0 <= row[4] <= 1000 and
                (row[3] != 6 or row == [6, 6, 6, 6, 0]) and
                (row[2] == 6 or row[2] == row[3] and row[4] >= 800), 'code')
    return rows, elapsed


def replay(root, mode, write):
    path = HERE/(mode+'126_trace.json')
    require(mode in m.MODES and not (write and path.exists()), 'destination')
    meta = dict(mode=mode, files=pins(mode), names=list(NAMES))
    stored = None if write else z.read(path.stem)
    require(write or all(stored[k] == v for k, v in meta.items())
            and len(stored['runs']) == 216, 'inputs')
    engine = model()
    data, _ = q.restore(root, mode)
    out = []
    for i, ((r, calls, _), (same, _, _, messages, _)) in enumerate(
            zip(q.repeated(data, 0), data, strict=True)):
        require(r is same, 'order')
        item = process(engine, r['clients'], calls, messages)
        unpack(item)
        if not write:
            saved = stored['runs'][i]
            require(saved[:2] == item[:2], 'prediction drift')
            unpack(saved)
        out.append(item)
    require(len(out) == 216, 'population')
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
