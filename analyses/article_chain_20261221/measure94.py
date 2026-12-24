"""Paired passive responses for the current cut and the interval beginning 150 ms earlier."""
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure93
from measure93 import (data, streams, MODES, DENSE, GRID, SOURCES, slices, code, check,
                       sha, HERE, packet, threadpool_limits)
from phase_replay.survival_fit import load

PIN = 'd7c919033abd0faaa90a76e37dd2150d3d95ab971f295b4d96c9890b49e393b7'
METHODS = ('recurrence', 'survival')


def serve():
    state,heads,model = load(PIN)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        status,y,z,joint = state.cut(scope,t,row['events'],row['sources'])
        primary = heads['recurrence'].score(z,status) if z is not None else heads['density'].score(y,status)
        decisions,p = model.score(joint)
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=[code(primary.possible),code(decisions)],
                                current=primary.probabilities,persist=p)))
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
                    posterior = ack['persist']
                    check(len(posterior) in (0,7) and (not posterior or abs(sum(posterior)-1)<1e-10),'joint score')
                    # Log rounded confidence in the top joint outcome and P(change).
                    rows.append([lag,*ack['calls'],posterior.index(max(posterior)) if posterior else -1,
                                 round(max(posterior)*1_000_000) if posterior else -1,
                                 round(posterior[-1]*1_000_000) if posterior else -1])
                trace.append([r['run_id'],rows])
                if len(trace)%84==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(selection=PIN,mode=mode,methods=METHODS,runs=trace,
                      script=sha(Path(__file__)),protocol=sha(Path(measure93.__file__)),parent=sha(Path(measure93.measure90.__file__)),
                      jitter=sha(HERE/'jitter89.py'),clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,condition = sys.argv[1:]
        check(condition in MODES,'mode')
        measure(data(Path(root)),condition,HERE/(condition+'94_trace.json'))
