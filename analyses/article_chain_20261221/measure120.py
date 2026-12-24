"""Measured local playback without providing any outcomes to the worker."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
from live120 import receiver, pack, parse, RULES
from parallel109 import encode, runs
from measure114 import GRID, returns
from measure119 import (check_scores, FILES as PREVIOUS, HERE, sha, SOURCES, require,
                        STEP, DENSE, slices, streams, CONDITIONS)

FILES = PREVIOUS + ('live120.py','measure120.py','PLAN120.md','measure114.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_returns.py',
                    '../../experiments/article2-attack-state-lab-v02/phase_return_gap.py')


def channels(record,rng):
    # The protected control feed carries only cumulative counts and a time bound.
    # A withheld last message can be detected without reading a future message.
    counts=dict(zero=0,regular=0,slow=0)
    for i,group in enumerate(returns(record,rng)):
        for k in counts:
            counts[k]+=len(group[k])
        packet={}
        for k,r in group.items():
            delay={'zero':0,'regular':1,'slow':3,'loss':1}[k]
            packet[k]=dict(rows=r,until=(i+4-delay)*STEP,count=counts['regular' if k=='loss' else k])
        yield packet


def measure(folder, mode, dest):
    require(not dest.exists() and mode in CONDITIONS, 'mode or destination')
    controls = {m: receiver(m) for m in RULES}
    trace = []
    loss = random.Random(1204026+CONDITIONS.index(mode))
    cmd = [sys.executable, '-I', '-B', str(HERE/'live120.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline()) == 'ready', 'worker')
            for n, (r, events, counts) in enumerate(streams(folder, mode)):
                rows = []
                sent = sha256()
                free = 0
                expected = {m: [None]*len(DENSE) for m in RULES}
                for i, ((_, batch),aux) in enumerate(zip(slices(events, GRID),channels(r,loss),strict=True)):
                    tick = i+4
                    header = dict(session=f's{n//2:011d}', task=f't{n:011d}', tick=tick,
                                  final=i+1 == len(DENSE))
                    row = dict(header, events=batch, sources=SOURCES, returns=aux)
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
                    rows.append([parsed, total, *msg['scores'], int(msg['source']=='observed'),msg['top'],msg['prob']])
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
    measure(Path(folder), mode, HERE/(mode+'120_trace.json'))
