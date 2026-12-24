"""One passive process per delivery condition. Durable output contains no event payload."""
from pathlib import Path
import json
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live99 as live
from refresh99 import STEP, replay
from score98 import read, require, HERE
from measure98 import (data, streams, slices, MODES, DENSE, PIN, SOURCES, sha, code)


def receipt(tick,free,elapsed):
    """The next packet cannot leave while the preceding one is being validated."""
    require(type(tick)==int and tick>=4 and type(free)==int and free>=0 and
            type(elapsed)==int and elapsed>0,'clock')
    return max(tick*STEP,free)+elapsed


def exchange(process,receiver,row,free):
    start = time.perf_counter_ns()
    process.stdin.write(live.pack(row))
    process.stdin.flush()
    reply = live.parse(process.stdout.readline())
    # Receipt is last byte read and parsed. Record validation time separately.
    arrival = time.perf_counter_ns()
    require(reply.get('kind')!='invalid' and tuple(reply[k] for k in ('session','task','tick','final'))==
            tuple(row[k] for k in ('session','task','tick','final')), 'invalid response')
    done = receiver.update(reply,receipt(row['tick'],free,arrival-start))
    require(done['kind']==reply['kind'], 'broken order')
    return reply,arrival-start,time.perf_counter_ns()-start


def measure(root,mode,dest):
    require(mode in MODES and not dest.exists(),'invalid mode or existing result')
    saved = read(mode+'98_trace')
    digest = sha(HERE/(mode+'98_trace.json'))
    require(saved['selection']==PIN and saved['mode']==mode and
            digest==read(mode+'98_result')['trace'],'replay input')
    command = [sys.executable,'-I','-B',str(HERE/'live99.py'),'--worker']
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
                expected = dict(replay(old,'primary'))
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
             files={s:sha(HERE/s) for s in ('live99.py','queued99.py','refresh99.py')},
             clock=time.get_clock_info('perf_counter').implementation)))


if __name__=='__main__':
    folder,condition = sys.argv[1:]
    measure(Path(folder),condition,HERE/(condition+'99_queued.json'))
