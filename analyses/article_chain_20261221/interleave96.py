"""Two streams under one session key. Check transport against frozen isolated replies."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
from live96 import at_receiver,pack,parse,STEP,ALL
import measure95 as w
from score96 import PROFILES,read,HERE,require,schedule,replies


def selected(records):
    picked = list(range(6))
    for p in PROFILES:
        picked += [i for i,r in enumerate(records) if i>=36 and r['profile']==p][:14]
    require(len(picked)==len(set(picked))==48,'missing profile')
    return picked


def play(mode,root):
    archive = w.data(root)
    selected_ids = selected(archive)
    seen = set(selected_ids)
    original = read(mode+'96_trace')
    require(w.sha(HERE/(mode+'96_trace.json'))==read(mode+'96_result')['trace'],'wrong source')
    samples = {}
    for j,(r,key,events) in enumerate(w.streams(archive,mode)):
        if j in seen:
            uid,log = original['runs'][j]
            require(uid==r['run_id'],'wrong order')
            schedule(log)
            samples[j] = list(w.slices(events,[k/20 for k in range(4,481)])),log
    cmd = [sys.executable,'-I','-B',str(HERE/'live96.py')]
    reasons = Counter()
    clocks = []
    calls = responses = 0
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as pipe:
        def exchange(payload):
            pipe.stdin.write(pack(payload))
            pipe.stdin.flush()
            return parse(pipe.stdout.readline())
        # Warm the interpreter on an empty, closed, unrelated task.
        warm = exchange(dict(session='warmup000000',task='task00000000',tick=4,
                             events=[],sources=w.SOURCES,final=True))
        require(warm['reason']=='no_followup','warmup')
        for pair in range(24):
            scopes = selected_ids[pair*2:pair*2+2]
            pending = [False,False]
            end = 0
            saved = []
            for i in range(len(w.DENSE)):
                tick = i+4
                end = max(tick*STEP,end)
                block = []
                for side in (0,1) if i%2==0 else (1,0):
                    seq,log = samples[scopes[side]]
                    batch = seq[i][1]
                    row = dict(session=f'session{pair:05d}',task=f'task{side:08d}',tick=tick,
                               sources=w.SOURCES,events=batch,final=i+1==len(log))
                    start = time.perf_counter_ns()
                    ack = exchange(row)
                    lag = time.perf_counter_ns()-start
                    end += lag
                    block.append(lag)
                    require(ack['session']==row['session'] and ack['task']==row['task']
                            and ack['tick']==tick and ack['cut_ns']==tick*STEP,'scope')
                    require([ack['current'],ack['interval']]==[log[i][1],log[i][4]],'head divergence')
                    calls += 1
                    reasons[ack['reason']] += 1
                    if ack['reason']=='pending':
                        require(i%4==0 and not pending[side] and ack['possible']==list(ALL),'pending')
                        pending[side] = True
                    elif ack['reason']=='between_requests':
                        require(i%4!=0 and not pending[side] and ack['possible']==list(ALL),'cadence')
                    else:
                        origin = i-int(pending[side])
                        require(origin%4==0 and ack['request_ns']==(origin+4)*STEP,'wrong request')
                        off,call = replies(log[origin],log[origin+1] if origin+1<len(log) else None)[3]
                        require((off==i-origin or (origin==476 and off==1)) and
                                ack['possible']==(list(ALL) if call==6 else [call]),'decision divergence')
                        actual = at_receiver(ack,end)
                        require(actual['reason']!='overdue','late exchange')
                        responses += 1
                        pending[side] = False
                saved.append(block)
            require(not any(pending),'unresolved')
            clocks.append(saved)
        pipe.stdin.close()
        require(pipe.wait(timeout=20)==0,'worker exit')
    require(calls==48*477 and responses==48*120,'missing response')
    return dict(calls=calls,responses=responses,reasons=reasons,trace=read(mode+'96_result')['trace'],
                worker=w.sha(HERE/'live96.py'),indices=selected_ids,mode=mode,lag_ns=clocks)


if __name__=='__main__':
    root,mode = sys.argv[1:]
    dest = HERE/(mode+'96_aligned.json')
    require(mode in w.MODES and not dest.exists(),'invalid mode or prior measurement')
    result = play(mode,Path(root))
    with dest.open('xb') as f:
        f.write(pack(result))
    print(mode,result['calls'],result['responses'],dict(result['reasons']))
