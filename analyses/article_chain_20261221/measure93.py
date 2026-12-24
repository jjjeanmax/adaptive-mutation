"""Timed isolated local exchange with resource names replaced before issuance."""
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure90
from measure90 import (data, streams as original_events, MODES, DENSE, GRID, SOURCES, slices, code, check,
                       sha, HERE, packet, threadpool_limits)
from phase_replay.density_fit import load, attach
from phase_density import DensityStream, predict

PIN = '65a564508ee260bff32075dae901c79e583380794afbd50985ddbaa9e3865e0c'
METHODS = ('support','density','recurrence')


def streams(archive,mode):
    for r,key,events in original_events(archive,mode):
        yield r,key,attach(events,[r],1.)


def serve():
    words,base,words92,heads = load(PIN)
    state = DensityStream(words,base,words92)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        answers = predict(state,heads,scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=[code(v.possible) for v in answers],
                                probabilities=[v.probabilities for v in answers],
                                reasons=[v.reason for v in answers])))
        sys.stdout.buffer.flush()
        if t==DENSE[-1]:
            state.close(scope)


def measure(archive,mode,dest):
    check(mode in MODES and DENSE[::4]==GRID and not dest.exists(),'invalid mode, grid or file')
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    trace = []
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker')
            for r,key,events in streams(archive,mode):
                rows = []
                for t,batch in slices(events,DENSE):
                    row = dict(key=key,end=t,events=batch,sources=SOURCES)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    check(ack['key']==key and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    check(len(ack['calls'])==len(METHODS) and lag>0,'missing answer')
                    rows.append([lag,*ack['calls']])
                trace.append([r['run_id'],rows])
                if len(trace)%84==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(selection=PIN,mode=mode,methods=METHODS,runs=trace,
                      script=sha(Path(__file__)),protocol=sha(Path(measure90.__file__)),
                      jitter=sha(HERE/'jitter89.py'),clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,condition = sys.argv[1:]
        check(condition in MODES,'mode')
        measure(data(Path(root)),condition,HERE/(condition+'93_trace.json'))
