"""One local timed response for two passive decisions, always on the same prefix."""
from pathlib import Path
import json
import random
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from cadence85 import HERE,DENSE,GRID,runs,check,read,sha
from phase_replay.order_delivery import packet
from phase_replay.risk_fit import transform,SOURCES,slices,threadpool_limits
from jitter89 import shift
from phase_replay.gaps_fit import load,GapStream

PIN = 'd4a906ad61a2c7bfec11814f2ff0c75ef69c31729e528c7449df52768aeb8dec'
METHODS = ('control','robust')
MODES = ('clean','delay','loss','jitter','joint','burst')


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


def streams(archive,mode):
    check(mode in MODES,'mode')
    for n,r in enumerate(archive):
        if n in (0,36):
            rng = random.Random(8901)
            loss = random.Random(90110)
        events,grid,factor = transform(r,mode if mode in ('clean','loss','delay') else 'clean')
        check(grid==DENSE and factor==1.,'grid')
        if mode=='joint':
            events = [e for e in events if loss.random()>=.10]
        if mode in ('jitter','joint'):
            events,_ = shift(events,'jitter',rng)
        if mode=='burst':
            offset = loss.randrange(50)
            events = [e for k,e in enumerate(events) if (k+offset)%50>=5]
        yield r,[str(n),'aggregate'],events


def infer(state,models,key,t,events,flags):
    x,status = state.cut(key,t,events,flags)
    return [models[m].score(x,status) for m in METHODS]


def serve():
    vocab,models = load(PIN)
    state = GapStream(vocab)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        answers = infer(state,models,scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=[code(v.possible) for v in answers],
                 reasons=[v.reason for v in answers],probabilities=[v.probabilities for v in answers])))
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
                    check(ack['key']==row['key'] and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    rows.append([lag,*ack['calls']])
                trace.append([r['run_id'],rows])
                if len(trace)%84==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(selection=PIN,mode=mode,methods=METHODS,runs=trace,
                      script=sha(Path(__file__)),jitter=sha(HERE/'jitter89.py'),
                      clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,condition = sys.argv[1:]
        check(condition in MODES,'mode')
        measure(data(Path(root)),condition,HERE/(condition+'90_trace.json'))
