"""Repeat on new delivery draws and on the same input without object equivalences."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from live106 import receiver, pack, parse, RULES
from measure105 import (check_scores, FILES as PREVIOUS, HERE, sha, SOURCES, require,
                        STEP, data, DENSE, transform, slices, attach, perturb)
FILES = PREVIOUS + ('live106.py', 'choose106.py', 'measure106.py', 'PREFIX106.md',
                    '../../experiments/article2-attack-state-lab-v02/phase_corroboration.py')
CONDITIONS = ('drop','chain','blind')


def streams(records, mode):
    require(mode in CONDITIONS, 'condition')
    for n, r in enumerate(records):
        if n in (0,36):
            loss, delay = random.Random(1062026), random.Random(1062027)
        raw, grid, factor = transform(r,'clean')
        require(grid == DENSE and factor == 1, 'grid')
        events = perturb(raw,'sporadic' if mode=='drop' else 'markov',loss,delay)
        if mode!='blind':
            events = attach(events,[r],1.)
        counts = [len(raw),len(raw)-len(events),sum(e['received_s']>=DENSE[-1] for e in events)]
        yield r, events, counts


def measure(folder, mode, dest):
    require(not dest.exists() and mode in CONDITIONS, 'mode or destination')
    controls = {m: receiver(m) for m in RULES}
    trace = []
    cmd = [sys.executable, '-I', '-B', str(HERE/'live106.py')]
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
    measure(Path(folder), mode, HERE/(mode+'106_trace.json'))
