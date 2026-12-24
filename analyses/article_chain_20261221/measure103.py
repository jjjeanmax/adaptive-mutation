"""Only passive replay of the 72 older streams. Save no event text or resource ids."""
from pathlib import Path
from hashlib import sha256
import random
import sys
import subprocess
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live103
from live103 import parse,pack,RULES
from phase_monitor import Receiver,STEP
from measure102 import HERE, sha, FILES as PREVIOUS, SOURCES, require
from phase_replay.risk_fit import transform
from phase_replay.density_fit import attach
from older98 import earlier,TICKS,END

FILES = PREVIOUS+('live103.py','measure103.py','choose103.py','RISK103.md',
                  '../../experiments/article2-attack-state-lab-v02/phase_competing.py',
                  '../../experiments/article2-attack-state-lab-v02/phase_monitor.py')
TRACE = HERE/'earlier103_trace.json'


def batches(records):
    rng = random.Random(1032026)
    for r in records:
        raw = transform(r,'clean')[0]
        events = []
        for e in raw:
            if rng.random()<.1:
                continue
            events.append(dict(e,received_s=e['received_s']+rng.randint(0,50000)/1e6))
        events.sort(key=lambda e:e['received_s'])
        attach(events,[r],1.)
        batches = [[] for _ in range(TICKS)]
        cursor = 0
        for e in events:
            while cursor<TICKS and e['received_s']>=(cursor+4)/20:
                cursor += 1
            if cursor<TICKS:
                batches[cursor].append(e)
        yield batches


def check_scores(scores):
    require(type(scores) is list and len(scores)==4 and all(type(x) is int for x in scores)
            and all(x in range(7) for x in scores[:2]) and 0<=scores[2]<=1000000
            and -1<=scores[3]<=1000000 and (scores[0]==6 or scores[3]>=0),'scores')


def measure(folder):
    require(not TRACE.exists(),'archive already measured')
    records = earlier.read(folder)
    earlier.verify(records,folder)
    receivers = {m:Receiver(m) for m in RULES}
    trace = []
    cmd = [sys.executable,'-I','-B',str(HERE/'live103.py')]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline())=='ready','worker not ready')
            for n,stream in enumerate(batches(records)):
                free = 0
                expected = {m:[None]*TICKS for m in RULES}
                rows = []
                for i,batch in enumerate(stream):
                    t = i+4
                    header = dict(session=f's{n//2:011d}',task=f't{n:011d}',tick=t,final=i+1==TICKS)
                    row = dict(header,events=batch,sources=SOURCES)
                    begin = time.perf_counter_ns()
                    p.stdin.write(pack(row))
                    p.stdin.flush()
                    msg = parse(p.stdout.readline())
                    parsed = time.perf_counter_ns()-begin
                    base = max(t*STEP,free)
                    require(all(msg[k]==v for k,v in header.items())
                            and set(msg['responses'])==set(RULES),'scope')
                    check_scores(msg['scores'])
                    for m,receiver in receivers.items():
                        replies = msg['responses'][m]
                        receipt = dict(header,mode=m,source=msg['source'],responses=replies)
                        receiver.receive(receipt,base+parsed)
                        for start,q,why in replies:
                            require(expected[m][start-4] is None,'duplicate reply')
                            expected[m][start-4] = [i,q]
                    total = time.perf_counter_ns()-begin
                    require(0<parsed<=total,'bad timer')
                    free = base+total
                    rows.append([parsed,total,*msg['scores']])
                require(all(None not in v for v in expected.values()),'missing reply')
                trace.append([rows,{m:sha256(pack(v)).hexdigest() for m,v in expected.items()}])
                if len(trace)%12==0:
                    print(len(trace),flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0 and len(trace)==72,'incomplete worker')
    out = dict(archive=earlier.PIN,files={k:sha(HERE/k) for k in FILES},runs=trace,
               clock=time.get_clock_info('perf_counter').implementation)
    with TRACE.open('xb') as f:
        f.write(pack(out))


if __name__=='__main__':
    measure(Path(sys.argv[1]))
