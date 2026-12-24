"""Replay old passive observations with new delivery errors. Archive only scores and timing."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live104
from live104 import receiver, pack, parse, RULES
from measure103 import check_scores, FILES as PREVIOUS
from measure102 import HERE, sha, SOURCES, require, STEP, data, DENSE
from phase_replay.risk_fit import transform, slices
from phase_replay.density_fit import attach
from jitter89 import shift

FILES = PREVIOUS + ('live104.py', 'choose104.py', 'measure104.py', 'HISTORY104.md',
                    'measure90.py', 'jitter89.py', 'measure93.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_history.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_replay/risk_fit.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_replay/density_fit.py')
CONDITIONS = ('random', 'blocks')


def perturb(events, mode, loss, delay):
    require(mode in CONDITIONS, 'bad condition')
    if mode == 'random':
        keep = [e for e in events if loss.random() >= .1]
    else:
        phase = loss.randrange(50)
        keep = [e for i, e in enumerate(events) if (i+phase) % 50 >= 5]
    return shift(keep, 'jitter', delay)[0]


def streams(records, mode):
    for n, r in enumerate(records):
        if n in (0, 36):
            loss, delay = random.Random(1042026), random.Random(1042027)
        raw, grid, factor = transform(r, 'clean')
        require(grid == DENSE and factor == 1, 'grid')
        events = attach(perturb(raw, mode, loss, delay), [r], 1.)
        yield r, events


def measure(folder, mode, dest):
    require(not dest.exists() and mode in CONDITIONS, 'mode or destination')
    controls = {m: receiver(m) for m in RULES}
    trace = []
    cmd = [sys.executable, '-I', '-B', str(HERE/'live104.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline()) == 'ready', 'worker')
            for n, (r, events) in enumerate(streams(data(folder), mode)):
                rows = []
                free = 0
                expected = {m: [None]*len(DENSE) for m in RULES}
                for i, (_, batch) in enumerate(slices(events, DENSE)):
                    tick = i+4
                    header = dict(session=f's{n//2:011d}', task=f't{n:011d}', tick=tick,
                                  final=i+1 == len(DENSE))
                    row = dict(header, events=batch, sources=SOURCES)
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
                    rows.append([parsed, total, *msg['scores']])
                require(all(None not in v for v in expected.values()), 'missing reply')
                trace.append([r['run_id'], rows, {m: sha256(pack(v)).hexdigest()
                                                 for m,v in expected.items()}])
                if len(trace) % 36 == 0:
                    print(mode, len(trace), flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20) == 0 and len(trace) == 252, 'worker incomplete')
    out = dict(mode=mode, files={k:sha(HERE/k) for k in FILES}, runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with dest.open('xb') as f:
        f.write(pack(out))


if __name__ == '__main__':
    folder, mode = sys.argv[1:]
    measure(Path(folder), mode, HERE/(mode+'104_trace.json'))
