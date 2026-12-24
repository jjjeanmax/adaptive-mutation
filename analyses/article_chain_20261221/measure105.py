"""New timing and input commitments for the predeclared delivery trials."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from live105 import receiver, pack, parse, RULES
from measure104 import (check_scores, FILES as PREVIOUS, HERE, sha, SOURCES, require,
                        STEP, data, DENSE, transform, slices, attach, shift)
FILES = PREVIOUS + ('live105.py', 'choose105.py', 'measure105.py', 'ACCESS105.md',
                    '../../experiments/article2-attack-state-lab-v02/phase_access.py')
CONDITIONS = ('sporadic','markov')


def perturb(events, mode, loss, delay):
    require(mode in CONDITIONS, 'condition')
    if mode == 'sporadic':
        keep = [e for e in events if loss.random() >= .1]
    else:
        missing = loss.random() < .1
        keep = []
        for e in events:
            if not missing:
                keep.append(e)
            if loss.random() < (1/5 if missing else 1/45):
                missing = not missing
    return shift(keep, 'jitter', delay)[0]


def streams(records, mode):
    for n, r in enumerate(records):
        if n in (0,36):
            loss, delay = random.Random(1052026), random.Random(1052027)
        raw, grid, factor = transform(r,'clean')
        require(grid == DENSE and factor == 1, 'grid')
        events = attach(perturb(raw,mode,loss,delay),[r],1.)
        counts = [len(raw),len(raw)-len(events),sum(e['received_s']>=DENSE[-1] for e in events)]
        yield r, events, counts


def measure(folder, mode, dest):
    require(not dest.exists() and mode in CONDITIONS, 'mode or destination')
    controls = {m: receiver(m) for m in RULES}
    trace = []
    cmd = [sys.executable, '-I', '-B', str(HERE/'live105.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline()) == 'ready', 'worker')
            for n, (r, events, counts) in enumerate(streams(data(folder), mode)):
                rows = []
                sent = sha256()
                free = 0
                expected = {m: [None]*len(DENSE) for m in RULES}
                for i, (_, batch) in enumerate(slices(events, DENSE)):
                    tick = i+4
                    header = dict(session=f's{n//2:011d}', task=f't{n:011d}', tick=tick,
                                  final=i+1 == len(DENSE))
                    row = dict(header, events=batch, sources=SOURCES)
                    sent.update(pack(batch))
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
                trace.append([r['run_id'], counts, sent.hexdigest(), rows, {m: sha256(pack(v)).hexdigest()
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
    measure(Path(folder), mode, HERE/(mode+'105_trace.json'))
