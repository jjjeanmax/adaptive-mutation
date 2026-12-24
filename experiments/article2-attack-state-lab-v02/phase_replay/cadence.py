"""Offline local timing of frozen phase decisions. No original sensor timing implied."""
import argparse
from bisect import bisect_left
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from phase_cadence import RollingStream
from phase_replay.blind_windows import MODELS, predictors
from phase_replay.order_delivery import packet, sanitize
from phase_replay.rank_delivery import serve
from phase_replay.replay import GRID, runs, check

DENSE = [i*.05 for i in range(4,481)]
KIND = 'offline.local.rolling.v1'
PRIOR = {'ordered':'delivery_trace.json', 'background':'background_trace.json'}


def replay(p, uid, record, expected):
    events = sorted(map(sanitize,record['events']),key=lambda e:e['received_s'])
    arrivals = [e['received_s'] for e in events]
    sources = {k:record['source_status'][k]=='available' for k in ('http','auth','flow')}
    check(all(sources.values()), 'archive with incomplete stream')
    trace = []
    first = 0
    for i,end in enumerate(DENSE):
        stop = bisect_left(arrivals,end,lo=first)
        body = dict(key=[str(uid),'aggregate'],end=end,events=events[first:stop],sources=sources)
        sent = time.perf_counter_ns()
        p.stdin.write(packet(body))
        p.stdin.flush()
        answer = json.loads(p.stdout.readline())
        check(answer['key']==body['key'] and answer['end']==end, 'scope mismatch')
        lag = time.perf_counter_ns()-sent
        phases = answer['phases']
        check(lag>0 and (phases==list(range(6)) or
              (len(phases)==1 and type(phases[0]) is int and phases[0] in range(6))), 'answer')
        call = phases[0] if len(phases)==1 else 6
        if i%4==0:
            check(call==expected[i//4][1], 'changed original decision')
        trace.append([lag,call])
        first = stop
    return trace


def measure(root, name, dest):
    check(not dest.exists() and DENSE[::4]==GRID, 'existing path or changed grid')
    archive = runs(root,'r06')
    prior = json.loads((HERE/PRIOR[name]).read_bytes())['runs']
    log = dict(kind=KIND,model=name,selection=MODELS[name],python=platform.python_version(),
               os=platform.system(),timer=time.get_clock_info('perf_counter').implementation,runs=[])
    with subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),name,'--worker'],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker not ready')
            for n,(r,(rid,obs)) in enumerate(zip(archive,prior,strict=True)):
                check(r['run_id']==rid and len(obs)==len(GRID), 'wrong run')
                log['runs'].append([rid,replay(p,n,r,obs)])
                if (n+1)%36==0:
                    print(name,n+1,'runs',flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0, 'worker failed')
    with dest.open('xb') as f:
        f.write(packet(log))


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('model', choices=MODELS)
    cli.add_argument('--worker',action='store_true')
    cli.add_argument('paths',nargs='*',type=Path)
    args = cli.parse_args()
    if args.worker:
        head,base = predictors()[args.model]
        serve(head,RollingStream(base))
    else:
        check(len(args.paths)==2,'expected archive directory and new trace path')
        measure(args.paths[0],args.model,args.paths[1])
