"""Timed causal replay with and without relative volume information."""
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure93
from measure93 import (data, streams, MODES, DENSE, GRID, SOURCES, slices, code, check,
                       sha, HERE, packet, threadpool_limits)
from phase_replay.volume_fit import load
from phase_volume import classify
import measure95

PIN = '731f8dce35983a50fec51a093192c1935b48a67900ce1afa364025ce4583f3a0'
METHODS = ('recurrence','volume','constant','onset')


def setup():
    state,heads = load(PIN)
    _,_,previous = measure95.load(measure95.PIN)
    return state,heads,previous['onset']


def infer(bundle,scope,t,batch,sources):
    state,heads,onset = bundle
    status,y,z,pair,parts = state.cut(scope,t,batch,sources)
    baseline = heads['density'].score(y,status) if z is None else heads['recurrence'].score(z,status)
    first = classify(heads,status,y,z,parts,t)
    flat = classify(heads,status,y,z,parts,t,constant=True)
    previous,_ = onset.score(pair)
    calls = [code(k.possible) for k in (baseline,first,flat)] + [code(previous)]
    return calls,[d.probabilities for d in (baseline,first,flat)]


def serve():
    bundle = setup()
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        calls, probs = infer(bundle,scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=calls,probabilities=probs)))
        sys.stdout.buffer.flush()
        if t==DENSE[-1]:
            bundle[0].close(scope)


def pack(calls, probabilities):
    result = list(calls)
    check(len(calls)==len(METHODS) and len(probabilities)==3,'incomplete output')
    for p in probabilities:
        check(len(p) in (0,6) and (not p or abs(sum(p)-1)<1e-10),'bad probabilities')
        result.extend([round(v*1_000_000) for v in p] if p else [-1]*6)
    return result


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
                    rows.append([lag,*pack(ack['calls'],ack['probabilities'])])
                trace.append([r['run_id'],rows])
                if len(trace)%84==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(selection=PIN,onset=measure95.PIN,mode=mode,methods=METHODS,runs=trace,
                      script=sha(Path(__file__)),protocol=sha(Path(measure93.__file__)),parent=sha(Path(measure93.measure90.__file__)),
                      jitter=sha(HERE/'jitter89.py'),clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,condition = sys.argv[1:]
        check(condition in MODES,'mode')
        measure(data(Path(root)),condition,HERE/(condition+'98_trace.json'))
