"""Lock two optional readings on every tick before checking endpoint ownership."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs306 as p
from inputs306 import HERE, check, sha, STEP
from phase_gaps import GapModel

SIZES = dict(r04=(72,357), r06=(216,477))
FMT = struct.Struct('<Q4B4H')


def path(part, mode):
    check(part in SIZES and mode in p.MODES)
    return HERE/f'{part}_{mode}306.z'


def packet(x):
    return json.dumps(x, separators=(',',':'),allow_nan=False).encode('ascii')+b'\n'


def load():
    data = json.loads(p.MODEL.read_bytes())
    check(data['source']==p.ARCHIVES['r05'][1])
    check(all(sha(HERE/n)==v for n,v in data['files'].items()))
    return [GapModel(data['models'][name]['model']) for name in p.NAMES]


def predict(models, rows):
    labels, confidence = [], []
    for j, model in enumerate(models):
        for x in rows:
            if x is None:
                labels.append(6)
                confidence.append(0)
            else:
                d = model.score(x[j],'observed')
                labels.append(d.possible[0] if len(d.possible)==1 else 6)
                confidence.append(round(10000*max(d.probabilities)))
    return labels+confidence


def serve():
    models = load()
    print(sha(p.MODEL),flush=True)
    for line in sys.stdin.buffer:
        i,t,http,clients = json.loads(line)
        if t==4*STEP:
            obs = p.Lanes()
            current = i
        check(current==i)
        x = obs.update(t,http,clients)
        sys.stdout.buffer.write(packet([i,t,*predict(models,x)]))
        sys.stdout.buffer.flush()


def capture(part, mode, root):
    rows = p.records(root,part)
    dst = path(part,mode)
    size,n = SIZES[part]
    check(len(rows)==size and not dst.exists())
    trace = bytearray()
    inputs = sha256()
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as w:
        try:
            check(w.stdout.readline().decode().strip()==sha(p.MODEL))
            for i,(groups,_) in enumerate(p.streams(rows,mode)):
                check(len(groups)==n)
                for t,http,clients in groups:
                    start = time.perf_counter_ns()
                    buf = packet([i,t,http,clients])
                    w.stdin.write(buf)
                    w.stdin.flush()
                    answer = json.loads(w.stdout.readline())
                    lag = time.perf_counter_ns()-start
                    check(answer[:2]==[i,t] and lag>0)
                    trace.extend(FMT.pack(lag,*answer[2:]))
                    inputs.update(buf)
        finally:
            w.stdin.close()
        check(w.wait(timeout=30)==0)
    check(len(trace)==FMT.size*size*n)
    with dst.open('xb') as f:
        f.write(inputs.digest())
        f.write(zlib.compress(trace,9))
    print(dst.name,sha(dst),flush=True)


def seal():
    files = [path(part,m) for part in SIZES for m in p.MODES]
    files += [p.MODEL, HERE/'capture306.py', HERE/'score306.py', HERE/'score135.py',
              HERE/'prepare135.py', HERE/'forecasts305.json']
    p.save(HERE/'pins306.json',{f.name:sha(f) for f in files})


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve()
    elif sys.argv[1:]==['--seal']:
        seal()
    else:
        for part in ('r06','r04'):
            capture(part,sys.argv[2],Path(sys.argv[1]))
