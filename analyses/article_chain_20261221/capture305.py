"""Replay without reference labels in the streaming worker. Run from this directory."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB)]
from phase_snapshot_refresh import Revisions, RULES, require

MODES = ('clean', 'loss', 'burst')
PACK = struct.Struct('<Q5B')
SEAL = ('PLAN305.md', 'capture305.py', 'live96.py', 'adaptive95.py',
        'measure90.py', 'measure93.py', 'measure95.py', 'score305.py',
        '../../experiments/article2-attack-state-lab-v02/phase_snapshot_refresh.py')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pins():
    return {f: digest(HERE/f) for f in SEAL}


def worker():
    import live96 as l
    with l.frozen.threadpool_limits(limits=1):
        engine = l.Stream()
        print(l.frozen.PIN, flush=True)
        for line in sys.stdin.buffer:
            row = l.parse(line)
            if row['tick'] == 4:
                seq = Revisions()
            snapshot = seq.update(row, engine.update(row))
            sys.stdout.buffer.write(l.pack([row['session'], row['tick'], *snapshot.calls]))
            sys.stdout.buffer.flush()
        require(not engine.active)


def capture(root, mode, dest):
    import live96 as l
    meta = pins()
    records = l.frozen.data(root)
    require(mode in MODES and len(records) == 252 and not dest.exists())
    trace = bytearray()
    cmd = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--worker']
    grid = [t/20 for t in range(4,481)]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(p.stdout.readline().decode().strip() == l.frozen.PIN)
            for i, (_, key, events) in enumerate(l.frozen.streams(records, mode)):
                if i < 36:
                    continue
                require(key == [str(i), 'aggregate'])
                alias = 'stream305%04d' % i
                for tick, (_, batch) in enumerate(l.frozen.slices(events, grid), 4):
                    row = dict(session=alias, task='aggregate305', tick=tick, events=batch,
                               sources=l.frozen.SOURCES, final=tick==480)
                    before = time.perf_counter_ns()
                    p.stdin.write(l.pack(row))
                    p.stdin.flush()
                    answer = json.loads(p.stdout.readline())
                    lag = time.perf_counter_ns() - before
                    require(lag > 0 and answer[:2] == [alias, tick])
                    trace.extend(PACK.pack(lag, *answer[2:]))
                if (i-35) % 54 == 0:
                    print(mode, i-35, flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=30) == 0)
    require(len(trace) == PACK.size*216*477 and pins() == meta)
    with dest.open('xb') as f:
        f.write(zlib.compress(trace, 9))
    print(mode, digest(dest), flush=True)


if __name__ == '__main__':
    if sys.argv[1:] == ['--worker']:
        worker()
    elif sys.argv[1:] == ['--seal']:
        paths = [HERE / ('trace305_' + m + '.z') for m in MODES]
        with (HERE/'forecasts305.json').open('x') as out:
            json.dump(dict(inputs=pins(), rules=RULES, traces={p.name:digest(p) for p in paths}),
                      out, indent=2)
            out.write('\n')
    else:
        for m in sys.argv[2:]:
            capture(Path(sys.argv[1]), m, HERE / ('trace305_' + m + '.z'))
