"""Check a stricter renewal on frozen causal histories and preserve original costs."""
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
import time

import old127 as old
import score127 as s
from score127 import q, z, m, HERE, sha, require, CONTROL
from measure127 import pack, encode
from phase_local_pause import LocalPause, NAMES

ALL = CONTROL + NAMES
OLD = {'single':'d46993cb1ad3ee16dac86a4bbf16d7e5eb7de7c65efcedab6aadf69c4e8d13ef',
       'bursts':'4a3070665c36f5f1907a28f8f9b4a37664ea01841ca536e8ce060cd8b651f507'}


def cases(root, archive, mode):
    if archive == 'r06':
        rows, _ = s.restore(root, mode)
        for record, calls, raw, messages, previous in rows:
            requests = [[tick, events, frame, base[4], ok]
                        for (tick, events, frame, _, _, ok), base in
                        zip(messages, calls['fresh'], strict=True)]
            yield requests, (record, calls, raw, messages)
    else:
        base, meta = old.source(mode)
        name = mode+'127_earlier'
        require(sha(HERE/(name+'.json')) == OLD[mode], 'clock')
        saved = old.load(name, meta)
        records = old.o.earlier.read(root)
        for record, stream, row, log in zip(records, old.o.streams(records, mode),
                                            base, saved, strict=True):
            series, times, _ = old.reconstruct(stream, row, log)
            last = -1
            requests = []
            for msg, (_, _, values) in zip(stream, series, strict=True):
                args, last = old.request(msg, values[old.FRESH], last)
                requests.append(args)
            yield requests, (record, series, times)


def pins(archive, mode):
    return dict(archive=archive, mode=mode, names=list(NAMES),
                clock=(s.PINS if archive == 'r06' else OLD)[mode],
                files={p: sha(HERE/p) for p in ('measure127b.py','PLAN127B.md','old127.py',
                       'score127.py','../../experiments/article2-attack-state-lab-v02/phase_boundary.py',
                       '../../experiments/article2-attack-state-lab-v02/phase_local_pause.py')})


def apply(requests):
    tracker = LocalPause()
    elapsed, codes = [], []
    digest = sha256()
    for item in requests:
        start = time.perf_counter_ns()
        wire = pack(item)
        row = tracker.step(*z.parse(wire))
        reply = pack(row)
        require(z.parse(reply) == row, 'delivery')
        elapsed.append(time.perf_counter_ns()-start)
        codes.append(row)
        digest.update(wire)
        digest.update(reply)
    require(tracker.base.valid, 'damaged frame')
    return [digest.hexdigest(), encode(codes), encode(elapsed)]


def unpack(item, requests):
    codes, times = m.decode(item[1]), m.decode(item[2])
    digest = sha256()
    for args, row, cost in zip(requests, codes, times, strict=True):
        _, _, frame, fresh, ok = args
        require(type(cost) is int and cost > 0 and len(row) == 3 and
                all(type(c) is int and c in (0, fresh, 6) for c in row), 'row')
        if not ok:
            require(row == [6]*3, 'empty')
        elif any(v is None for v in frame['parts']):
            require(row[1:] == [fresh]*2 and row[0] in (0, fresh), 'partial')
        else:
            require(row[0] == row[2], 'complete')
        digest.update(pack(args))
        digest.update(pack(row))
    require(digest.hexdigest() == item[0], 'digest')
    return codes, times


def replay(root, mode, write):
    path = HERE/(mode+'127b_trace.json')
    require(mode in m.MODES and not (write and path.exists()), 'destination')
    previous = None if write else z.read(path.stem)
    out = {}
    for archive, n, ticks in [('r04', 72, 357), ('r06', 216, 477)]:
        meta = pins(archive, mode)
        runs = []
        if not write:
            saved = previous[archive]
            require(saved['meta'] == meta and len(saved['runs']) == n, 'binding')
        for i, (requests, _) in enumerate(cases(root, archive, mode)):
            require(len(requests) == ticks, 'coverage')
            item = apply(requests)
            unpack(item, requests)
            if not write:
                check = saved['runs'][i]
                unpack(check, requests)
                require(item[:2] == check[:2], 'replay')
            runs.append(item)
        require(len(runs) == n and pins(archive, mode) == meta, 'replay count')
        out[archive] = dict(meta=meta, runs=runs)
    if write:
        with path.open('xb') as f:
            f.write(pack(out))
    print(mode, sha(path))


if __name__ == '__main__':
    root, mode, *flags = sys.argv[1:]
    require(flags in ([], ['--write']), 'flags')
    with localcontext() as ctx:
        ctx.prec = 60
        replay(Path(root), mode, bool(flags))
