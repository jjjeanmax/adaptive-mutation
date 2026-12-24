"""Measure agree and both against the frozen stream inputs in the same process."""
from pathlib import Path
from hashlib import sha256
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live102 as live
from live102 import MODES, pack, parse
from measure101 import (HERE, data, streams, slices, CONDITIONS, DENSE, PIN, SOURCES,
                        sha, check_reference, exchange, require, STEP, FILES as PREVIOUS)

FILES = PREVIOUS + ('live102.py','measure102.py','EARLY102.md',
                    '../../experiments/article2-attack-state-lab-v02/phase_early.py')


def measure(folder,condition,dest):
    require(condition in CONDITIONS and not dest.exists(),'invalid mode or destination')
    saved, digest = check_reference(condition)
    consumer = live.Consumer()
    trace = []
    cmd = [sys.executable,'-I','-B',str(HERE/'live102.py')]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            require(parse(p.stdout.readline())=='ready','worker not ready')
            for n,((r,_,events),(uid,old)) in enumerate(zip(
                    streams(data(folder),condition), saved, strict=True)):
                require(r['run_id']==uid and len(old)==477,'run')
                rows = []
                free = 0
                expected = {m:[None]*len(old) for m in MODES}
                for i,((_,batch),raw) in enumerate(zip(slices(events,DENSE),old,strict=True)):
                    row = dict(session=f's{n//2:011d}',task=f't{n:011d}',tick=i+4,events=batch,
                               sources=SOURCES,final=i+1==len(old))
                    msg,usable,times = exchange(p,consumer,row,free)
                    free = max(free,(i+4)*STEP)+times[2]
                    require(msg['current']==raw[3] and msg['onset']==raw[4]
                            and msg['confidence']==max(0,raw[21]),'same observations')
                    for m in MODES:
                        for (s,q,_),(a,u) in zip(msg['responses'][m],usable[m],strict=True):
                            require(a==s and expected[m][s-4] is None,'duplicate')
                            expected[m][s-4] = [i,q,u]
                    rows.append(times)
                require(all(None not in v for v in expected.values()),'missing decisions')
                trace.append((uid,rows,{m:sha256(pack(v)).hexdigest() for m,v in expected.items()}))
                if len(trace)%63==0:
                    print(condition,len(trace),flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0 and len(trace)==252,'incomplete worker')
    report = dict(condition=condition,prior=digest,models=PIN,runs=trace,
                  clock=time.get_clock_info('perf_counter').implementation,
                  files={s:sha(HERE/s) for s in FILES})
    with dest.open('xb') as f:
        f.write(pack(report))


if __name__=='__main__':
    folder,condition = sys.argv[1:]
    require(condition in CONDITIONS,'invalid delivery mode')
    measure(Path(folder),condition,HERE/(condition+'102_clock.json'))
