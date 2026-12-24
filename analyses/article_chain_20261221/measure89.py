"""One local timed response for three passive decisions, always on the same prefix."""
from pathlib import Path
import json
import platform
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cadence85 import HERE,DENSE,GRID,runs,check,read,sha
from phase_replay.order_delivery import packet
from phase_replay.risk_fit import load,transform,SOURCES,slices,RiskStream,threadpool_limits

PIN = 'e4ae2c4fdd6ffd8584cac2e2e422db7768f2d12af854e167761ab7dac51d6db9'
METHODS = ('relative','instant','history')
MODES = ('clean','delay','loss')


def data(root):
    first = runs(root,'r05')
    test = [r for r in first if r['split']=='test']
    held = {r['family'] for r in test}
    check(len(test)==36 and not held.intersection(r['family'] for r in first if r['split']!='test'),
          'test families')
    return test+runs(root,'r06')


def code(possible):
    check(tuple(possible)==tuple(range(6)) or len(possible)==1 and possible[0] in range(6),'output')
    return int(possible[0]) if len(possible)==1 else 6


def infer(state,models,key,t,events,flags):
    base,leader,x = state.cut(key,t,events,flags)
    calls = [code(base.possible)]
    values = [None if leader is None else float(base.probabilities[leader])]
    for name in METHODS[1:]:
        possible,p = models[name].apply(leader,x)
        calls.append(code(possible))
        values.append(p)
    check(all(c==6 or c==leader for c in calls),'switched leader')
    return calls,leader,values


def serve():
    head,models = load(PIN)
    state = RiskStream(head)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        calls,leader,values = infer(state,models,scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=calls,leader=leader,scores=values)))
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
            for n,r in enumerate(archive):
                events,grid,factor = transform(r,mode)
                check(grid==DENSE and factor==1.,'unexpected grid')
                rows = []
                for t,batch in slices(events,grid):
                    row = dict(key=[str(n),'aggregate'],end=t,events=batch,sources=SOURCES)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    check(ack['key']==row['key'] and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    rows.append([lag,*ack['calls']])
                trace.append([r['run_id'],rows])
                if (n+1)%36==0:
                    print(mode,n+1,flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(selection=PIN,mode=mode,methods=METHODS,runs=trace,
                      script=sha(Path(__file__)),python=platform.python_version(),os=platform.system(),
                      clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,condition = sys.argv[1:]
        check(condition in MODES,'mode')
        measure(data(Path(root)),condition,HERE/(condition+'89_trace.json'))
