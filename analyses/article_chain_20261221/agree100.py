"""Separate timing of the secondary agreement policy. No training or evaluation in the child."""
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live100 as live
from phase_entry import Entry
from refresh99 import STEP


def worker():
    engine = live.Stream()
    engine.policy = Entry('agree')
    out = sys.stdout.buffer
    out.write(live.pack('ready'))
    out.flush()
    for line in sys.stdin.buffer:
        try:
            live.require(line.endswith(b'\n'))
            msg = engine.update(live.parse(line))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            msg = dict(kind='invalid',decision=False,reason='invalid_record',
                       request_ns=None,deadline_ns=None,possible=list(live.ALL))
        out.write(live.pack(msg))
        out.flush()
    live.require(not engine.policy.active)


if __name__=='__main__' and sys.argv[1:]==['--worker']:
    with live.worker.threadpool_limits(limits=1):
        worker()
    sys.exit(0)


from score98 import read, require, HERE
from measure98 import (data, streams, slices, MODES, DENSE, PIN, SOURCES, sha, code)


from queued99 import exchange, receipt
from choice100 import choose


FILES = ('live100.py','live99.py','agree100.py','choice100.py','queued99.py','grid99.py','vote99.py',
         '../../experiments/article2-attack-state-lab-v02/phase_entry.py')


def measure(root,mode,dest):
    require(mode in MODES and not dest.exists(),'invalid mode or existing result')
    saved = read(mode+'98_trace')
    digest = sha(HERE/(mode+'98_trace.json'))
    require(saved['selection']==PIN and saved['mode']==mode and
            digest==read(mode+'98_result')['trace'],'replay input')
    command = [sys.executable,'-I','-B',str(HERE/'agree100.py'),'--worker']
    recv = live.Receiver()
    trace = []
    with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            require(live.parse(p.stdout.readline())=='ready','worker not ready')
            for n,((r,_,events),(uid,old)) in enumerate(zip(
                    streams(data(root),mode),saved['runs'],strict=True)):
                require(r['run_id']==uid,'wrong run')
                rows = []
                free = 0
                expected = dict(choose(old,j,'agree') for j in range(0,len(old),4))
                for i,((_,batch),raw) in enumerate(zip(slices(events,DENSE),old,strict=True)):
                    row = dict(session=f's{n//2:011d}',task=f't{n:011d}',tick=i+4,events=batch,
                               sources=SOURCES,final=i+1==len(old))
                    ack,arrival,total = exchange(p,recv,row,free)
                    free = receipt(row['tick'],free,total)
                    call = code(ack['possible']) if ack['decision'] else -1
                    require(ack['current']==raw[3] and ack['interval']==raw[4] and
                            call==expected.get(i,-1),'live and stored observations differ')
                    require(call<0 or ack['request_ns']==((i//4+1)*4)*STEP,'wrong request origin')
                    rows.append([arrival,total,call])
                trace.append((uid,rows))
                if len(trace)%84==0:
                    print(mode,len(trace),flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0 and len(trace)==252,'incomplete worker')
    with dest.open('xb') as f:
        f.write(live.pack(dict(mode=mode, prior=digest, model=PIN, runs=trace,
             files={s:sha(HERE/s) for s in FILES},
             clock=time.get_clock_info('perf_counter').implementation)))



if __name__=='__main__':
    folder,condition = sys.argv[1:]
    require(condition in MODES,'mode')
    measure(Path(folder),condition,HERE/(condition+'100_agree.json'))
