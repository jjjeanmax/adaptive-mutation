"""Frozen experimental variant for local replay. The input has no phase labels."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0,str(LAB))
from phase_observations import observe
from phase_replay.cadence import MODELS, DENSE, predictors
from phase_replay.order_delivery import packet, sanitize
from phase_replay.replay import check, runs
from phase_stability import StableEstimator

KIND = 'offline.local.rolling.stability.v1'


def serve(model):
    estimator = StableEstimator(*predictors()[model])
    sys.stdout.buffer.write(packet('ready'))
    sys.stdout.buffer.flush()
    for line in sys.stdin.buffer:
        payload = json.loads(line)
        check(set(payload)=={'key','end','events','sources'},'unexpected input')
        scope, end = tuple(payload['key']),payload['end']
        answer = estimator.estimate(scope,end,map(observe,payload['events']),payload['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=end,phases=answer.possible,
                                            reason=answer.reason,probabilities=answer.probabilities)))
        sys.stdout.buffer.flush()
        if end==DENSE[-1]:
            estimator.close(scope)


def replay(p, uid, record, expected):
    events = sorted(map(sanitize,record['events']),key=lambda e:e['received_s'])
    sources = {k:record['source_status'][k]=='available' for k in ('http','flow','auth')}
    check(all(sources.values()), 'archive with incomplete stream')
    first = 0
    trace = []
    for end,(_,old) in zip(DENSE,expected,strict=True):
        stop = first
        while stop<len(events) and events[stop]['received_s']<end:
            stop += 1
        body = dict(key=[str(uid),'aggregate'],end=end,events=events[first:stop],sources=sources)
        sent = time.perf_counter_ns()
        p.stdin.write(packet(body))
        p.stdin.flush()
        ack = json.loads(p.stdout.readline())
        check(ack['key']==body['key'] and ack['end']==end, 'scope mismatch')
        lag = time.perf_counter_ns()-sent
        choices = ack['phases']
        check(lag>0 and (choices==list(range(6)) or
              (len(choices)==1 and type(choices[0]) is int and choices[0] in range(6))), 'answer')
        call = choices[0] if len(choices)==1 else 6
        if ack['reason']=='recent_majority':
            check(old==6 and call<6 and ack['probabilities'][call]>.5, 'unexpected override')
        else:
            check(call==old, 'baseline changed')
        trace.append([lag,call])
        first = stop
    return trace


def measure(root,name,prior,dest):
    archive = runs(root,'r06')
    log = dict(kind=KIND,model=name,selection=MODELS[name],python=platform.python_version(),
               os=platform.system(),timer=time.get_clock_info('perf_counter').implementation,runs=[])
    observed = json.loads(prior.read_bytes())
    check(not dest.exists() and observed['model']==name and observed['selection']==MODELS[name],
          'existing output or wrong baseline')
    with subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),name,'--worker'],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker not ready')
            for n,(r,(rid,obs)) in enumerate(zip(archive,observed['runs'],strict=True)):
                check(r['run_id']==rid, 'wrong run')
                log['runs'].append([rid,replay(p,n,r,obs)])
                if (n+1)%36==0:
                    print(name,n+1,'runs',flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker failed')
    with dest.open('xb') as f:
        f.write(packet(log))


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('model',choices=MODELS)
    cli.add_argument('--worker',action='store_true')
    cli.add_argument('paths',nargs='*',type=Path)
    args = cli.parse_args()
    if args.worker:
        serve(args.model)
    else:
        check(len(args.paths)==3,'expected archive directory, original trace and new trace path')
        measure(args.paths[0],args.model,*args.paths[1:])
