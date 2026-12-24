"""Paired passive receipt test. Late observations never change an earlier decision."""
import json
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure90 import (PIN,DENSE,MODES,code,check,sha,HERE,read,packet,
                       load,GapStream,streams,slices,data,SOURCES,threadpool_limits)
from cadence85 import PROFILES,timeline,LIMIT,write
from risk89 import match
from phase_gaps import project


def pair(state,model,key,t,batch,flags):
    x,status = state.cut(key,t,batch,flags)
    first = model.score(x,status)
    second = first
    if status=='empty_window':
        tick,h,_ = state.rows[key]
        if any(a>=(tick-5)*.05 and b>=(tick-4)*.05 for a,_,b in h):
            second = model.score(project(h,t,state.lex),'observed')
    return first,second


def leader(d):
    return d.probabilities.index(max(d.probabilities)) if d.probabilities else 6


def serve():
    vocab,models = load(PIN)
    state = GapStream(vocab)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        answers = pair(state,models['robust'],scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=[code(v.possible) for v in answers],
                 reasons=[v.reason for v in answers],probabilities=[v.probabilities for v in answers])))
        sys.stdout.buffer.flush()
        if t==DENSE[-1]:
            state.close(scope)


def measure(archive,mode,path):
    check(not path.exists(),'timings exist')
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    saved = []
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker')
            for n,(r,key,events) in enumerate(streams(archive,mode)):
                if n<36:
                    continue
                rows = []
                for t,batch in slices(events,DENSE):
                    row = dict(key=key,end=t,events=batch,sources=SOURCES)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    check(ack['key']==key and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    leads = [v.index(max(v)) if v else 6 for v in ack['probabilities']]
                    rows.append([lag,*ack['calls'],*leads])
                saved.append([r['run_id'],rows])
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with path.open('xb') as f:
        f.write(packet(dict(selection=PIN,mode=mode,script=sha(Path(__file__)),runs=saved)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,mode = sys.argv[1:]
        check(mode in MODES,'mode')
        measure(data(Path(root)),mode,HERE/(mode+'90_extra.json'))
