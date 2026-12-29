"""No action, event index, phase, ownership or planned start reaches the worker."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import zlib
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs307 as p
from inputs307 import HERE, LAB, N, MODES, check, sha, save
from phase_lane_forecast import Forecast, CUTOFF
from phase_gaps import GapModel
from capture306 import packet

FMT=struct.Struct('<Q8B8H')
MODEL=HERE/'trained307.json'
OLD=HERE/'trained306t.json'


def path(part,mode):
    check(part in N and mode in MODES)
    return HERE/f'{part}_{mode}307.z'


def load():
    base,data=[json.loads(f.read_bytes()) for f in (OLD,MODEL)]
    check(CUTOFF==p.FIX and all(x['source']==p.p.ARCHIVES['r05'][1] for x in (base,data)))
    for doc in (base,data):
        check(all(sha(HERE/n)==h for n,h in doc['files'].items()))
    return (GapModel(base['model']),*(GapModel(data['models'][k]['model'])
                                     for k in ('history','admission')))


def serve():
    models=load()
    print(sha(MODEL),flush=True)
    for line in sys.stdin.buffer:
        i,t,http,clients=json.loads(line)
        if t==p.STEPS:
            state=Forecast(*models)
            current=i
        check(current==i)
        codes,conf=state.update(t,http,clients)
        sys.stdout.buffer.write(packet([i,t,*codes,*conf]))
        sys.stdout.buffer.flush()


def capture(root,part,mode):
    out=path(part,mode)
    check(not out.exists())
    trace=bytearray()
    inputs=sha256()
    cmd=[sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    rows=p.records(root,part)
    check(len(rows)==N[part][0])
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as w:
        try:
            check(w.stdout.readline().decode().strip()==sha(MODEL))
            for i,(groups,_) in enumerate(p.streams(rows,mode)):
                check(len(groups)==N[part][1])
                for t,http,clients in groups:
                    start=time.perf_counter_ns()
                    buf=packet([i,t,http,clients])
                    w.stdin.write(buf)
                    w.stdin.flush()
                    answer=json.loads(w.stdout.readline())
                    lag=time.perf_counter_ns()-start
                    check(answer[:2]==[i,t] and lag>0)
                    trace.extend(FMT.pack(lag,*answer[2:]))
                    inputs.update(buf)
        finally:
            w.stdin.close()
        check(w.wait(timeout=30)==0)
    check(len(trace)==FMT.size*N[part][0]*N[part][1])
    with out.open('xb') as f:
        f.write(inputs.digest())
        f.write(zlib.compress(trace,9))
    print(out.name,sha(out),flush=True)


def seal():
    files=[path(part,m) for part in N for m in MODES]+[MODEL,OLD,
           HERE/'inputs307.py',HERE/'capture307.py',HERE/'score307.py',LAB/'phase_lane_context.py',
           LAB/'phase_lane_admission.py',LAB/'phase_lane_forecast.py',HERE/'PLAN307.md']
    save(HERE/'pins307.json',{f.name:sha(f) for f in files})


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve()
    elif sys.argv[1:]==['--seal']:
        seal()
    else:
        for part in sys.argv[3:]:
            capture(Path(sys.argv[1]),part,sys.argv[2])
