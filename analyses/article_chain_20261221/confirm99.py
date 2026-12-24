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


from queued99 import exchange, receipt
from grid99 import choose
from timed99 import timing
from audit98 import records
import score99 as stats
from collections import Counter

FILES = ('live99.py','online99.py','confirm99.py','queued99.py','refresh99.py','grid99.py','vote99.py')


def expected_follow(log):
    return [choose(log,j,'follow') for j in range(0,len(log),4)]


def measure(root,mode,dest):
    require(mode in MODES and not dest.exists(),'invalid mode or existing result')
    saved = read(mode+'98_trace')
    digest = sha(HERE/(mode+'98_trace.json'))
    require(saved['selection']==PIN and saved['mode']==mode and
            digest==read(mode+'98_result')['trace'],'replay input')
    command = [sys.executable,'-I','-B',str(HERE/'online99.py'),'--worker']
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
                expected = dict(expected_follow(old))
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


def verify(root,mode):
    d = read(mode+'99_online')
    old = read(mode+'98_trace')
    require(d['prior']==sha(HERE/(mode+'98_trace.json')) and
            d['files']=={s:sha(HERE/s) for s in FILES} and
            d['mode']==mode and d['model']==PIN,'wrong source')
    truth = records(root,'r06')
    groups = {p:stats.blank() for p in stats.PROFILES}
    seen = set()
    latency = []
    queued = []
    for pos,((uid,log),(other,raw)) in enumerate(zip(d['runs'],old['runs'],strict=True)):
        require(uid==other,'run identity')
        replies,busy = timing(log,expected_follow(raw))
        if pos<36:
            continue
        require(uid not in seen,'duplicate')
        seen.add(uid)
        profile,ts,qs,routine = truth[uid]
        queued.extend(busy)
        for j,(i,call,_,done) in enumerate(replies):
            t = (j+1)*stats.START
            latency.append(done-t)
            stats.score(groups[profile],ts,qs,t,done,call,routine,i-4*j,stats.HORIZON)
    require(set(truth)==seen and len(latency)==25920,'incomplete')
    total = Counter()
    for cells in groups.values():
        total.update(stats.finish(cells))
    return dict(trace=sha(HERE/(mode+'99_online.json')),tables=groups,totals=total,
                maximum_ns=max(latency),queued_ticks=len(queued),max_queue_ns=max(queued,default=0))


if __name__=='__main__':
    folder,condition,*flags = sys.argv[1:]
    require(condition in MODES and flags in ([],['--measure']),'conditions')
    if flags:
        measure(Path(folder),condition,HERE/(condition+'99_online.json'))
    result = verify(Path(folder),condition)
    stats.write(condition+'99_online_result',result,['--write'] if flags else [])
    print(condition,result['maximum_ns'],result['totals']['pass_both'])
