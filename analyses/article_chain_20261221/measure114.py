"""Measured local playback without providing any outcomes to the worker."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
from live114 import receiver, pack, parse, RULES
from parallel109 import encode, runs
from measure111 import (check_scores, FILES as PREVIOUS, HERE, sha, SOURCES, require,
                        STEP, DENSE, transform, slices, attach, perturb)

FILES = PREVIOUS + ('live114.py','measure114.py','PLAN114.md',
                    '../../experiments/article2-attack-state-lab-v02/phase_returns.py')
CONDITIONS = ('single','bursts')
GRID = [i/20 for i in range(4,481)]


def returns(record, rng):
    out = {}
    for mode,delay in (('regular',50), ('zero',0), ('slow',150), ('loss',50)):
        lanes = {}
        buckets = [[] for _ in GRID]
        for c in sorted(record['clients'], key=lambda x:x['time_s']):
            if mode == 'loss' and rng.random() < .1:
                continue
            stamp = round(c['time_s']*1_000_000_000)
            received = stamp+delay*1_000_000
            i = max(0,received//STEP-3)
            if i < len(GRID):
                lane = lanes.setdefault(c['actor'],len(lanes))
                buckets[i].append([received,stamp,lane,c['status']])
        out[mode] = buckets
    return [{m:batches[i] for m,batches in out.items()} for i in range(len(GRID))]


def streams(root, mode):
    require(mode in CONDITIONS, 'condition')
    offset = CONDITIONS.index(mode)
    loss, delay = random.Random(1142026+offset), random.Random(1143026+offset)
    drops = random.Random(1144026+offset)
    for r in runs(root, 'r06'):
        raw, grid, factor = transform(r, 'clean')
        require(grid == DENSE and factor == 1, 'grid')
        events = perturb(raw, 'sporadic' if mode=='single' else 'markov', loss, delay)
        events = attach(events, [r], 1.)
        counts = [len(raw), len(raw)-len(events), sum(e['received_s'] >= DENSE[-1] for e in events)]
        yield r, events, counts, returns(r,drops)


def measure(folder, mode, dest):
    require(not dest.exists() and mode in CONDITIONS, 'mode or destination')
    controls = {m: receiver(m) for m in RULES}
    trace = []
    cmd = [sys.executable, '-I', '-B', str(HERE/'live114.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline()) == 'ready', 'worker')
            for n, (r, events, counts, batches) in enumerate(streams(folder, mode)):
                rows = []
                sent = sha256()
                free = 0
                expected = {m: [None]*len(DENSE) for m in RULES}
                for i, (_, batch) in enumerate(slices(events, GRID)):
                    tick = i+4
                    header = dict(session=f's{n//2:011d}', task=f't{n:011d}', tick=tick,
                                  final=i+1 == len(DENSE))
                    row = dict(header, events=batch, sources=SOURCES, returns=batches[i])
                    sent.update(pack(row))
                    begin = time.perf_counter_ns()
                    p.stdin.write(pack(row))
                    p.stdin.flush()
                    msg = parse(p.stdout.readline())
                    parsed = time.perf_counter_ns()-begin
                    base = max(tick*STEP, free)
                    require(all(msg[k] == v for k,v in header.items())
                            and set(msg['responses']) == set(RULES), 'scope')
                    check_scores(msg['scores'])
                    for m, target in controls.items():
                        replies = msg['responses'][m]
                        receipt = dict(header, mode=m, source=msg['source'], responses=replies)
                        target.receive(receipt, base+parsed)
                        for start, q, _ in replies:
                            require(expected[m][start-4] is None, 'duplicate reply')
                            expected[m][start-4] = [i, q]
                    total = time.perf_counter_ns()-begin
                    require(0 < parsed <= total, 'timer')
                    free = base+total
                    rows.append([parsed, total, *msg['scores'], int(msg['source']=='observed')])
                require(all(None not in v for v in expected.values()), 'missing reply')
                trace.append([r['run_id'], counts, sent.hexdigest(), encode(rows), {m: sha256(pack(v)).hexdigest()
                                                 for m,v in expected.items()}])
                if len(trace) % 36 == 0:
                    print(mode, len(trace), flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20) == 0 and len(trace) == 216, 'worker incomplete')
    out = dict(mode=mode, files={k:sha(HERE/k) for k in FILES}, runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with dest.open('xb') as f:
        f.write(pack(out))


if __name__ == '__main__':
    folder, mode = sys.argv[1:]
    measure(Path(folder), mode, HERE/(mode+'114_trace.json'))
