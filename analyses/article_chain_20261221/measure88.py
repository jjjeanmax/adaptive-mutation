"""Local time from serialization to receipt. No new network activity."""
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.recovery_fit import RecoveryStream,frozen,check,runs,frames,GRID,stream
from phase_replay.pace_check import PIN as BASE
from phase_replay.pace_fit import frozen as old,frames as control_frames
from phase_replay.cadence import DENSE,replay,packet,serve
from phase_cadence import RollingStream
from phase_background import BackgroundStream

PIN = '4ea754e20ab0259468df2e222be5a383bf5aae89a7a03374e528f0e75a285ea2'
KIND = 'offline.local.recovery.v1'
MODELS = dict(relative=PIN,age=PIN,control=BASE)


def model_and_stream(name):
    if name=='control':
        head,config = old(BASE)[name]
        return head,RollingStream(BackgroundStream(vocabulary=config['vocabulary'],extra=True))
    head,config = frozen(PIN)[name]
    return head,RecoveryStream(dense=True,**config)


def measure(archive,name,dest):
    check(not dest.exists() and DENSE[::4]==GRID,'existing file or wrong grid')
    log = dict(kind=KIND,model=name,selection=MODELS[name],python=platform.python_version(),
               os=platform.system(),timer=time.get_clock_info('perf_counter').implementation,runs=[])
    if name=='control':
        (head,cfg),project = old(BASE)[name],control_frames
    else:
        (head,cfg),project = frozen(PIN)[name],frames
    with subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),name,'--worker'],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker not ready')
            for n,r in enumerate(archive):
                expected = []
                for x,state in project(stream(r),cfg):
                    phase = head.score(x,state).possible
                    expected.append([None,phase[0] if len(phase)==1 else 6])
                log['runs'].append([r['run_id'],replay(p,n,r,expected)])
                if (n+1)%72==0:
                    print(name,n+1,'streams',flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker failed')
    with dest.open('xb') as f:
        f.write(packet(log))


if __name__=='__main__':
    if sys.argv[2:]==['--worker']:
        serve(*model_and_stream(sys.argv[1]))
    else:
        data = runs(Path(sys.argv[1]),'r06')
        for name in sys.argv[2:] or MODELS:
            measure(data,name,HERE/(name+'88_trace.json'))
