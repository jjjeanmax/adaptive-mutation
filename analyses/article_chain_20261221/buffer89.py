"""Paired diagnostic for timing jitter. Score at cut and again when delivered."""
import sys
import time
import subprocess
import random
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from jitter89 import shift
from measure89 import (json,packet,PIN,load,transform,sha,read,check,SOURCES,HERE,
                       RiskStream,infer,threadpool_limits,METHODS,DENSE)
from risk89 import (anchors,macro_f1,summarize,ns,match,write,timeline,PROFILES,bisect_left)
from cadence85 import runs,changes
from phase_observations import observe

WAITS = {'arrival':0,'buffer':51000000}


def release(events,pending,prev,t,mode):
    """For a bounded lag replay, release in event time with a lag of 51 ms.
    The unmodified projection instead uses raw receipt order and no dwell time.
    """
    wait = WAITS[mode]
    last = ns(prev)+wait if prev else 0
    queue = list(pending)
    for e in events:
        at,_ = observe(e)
        check(last<=ns(at)<ns(t)+wait,'future or duplicate batch')
        last = ns(at)
        if wait:
            check(ns(at)-ns(e['occurred_s'])<=wait,'outside delay envelope')
            check(e['occurred_s']>=prev,'late behind watermark')
            # Virtual source clock. This is a fixed zero-delay projection,
            # not a claim that the actual transport delay is zero.
            queue.append(dict(e,received_s=e['occurred_s']))
        else:
            queue.append(e)
    queue.sort(key=lambda e:e['received_s'])
    j = bisect_left([e['received_s'] for e in queue],t)
    return queue[:j],queue[j:]


def serve(mode):
    head,models = load(PIN)
    states = RiskStream(head)
    print('"ready"',flush=True)
    tails = {}
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        prev,pending = tails.get(scope,(0,[]))
        batch,tail = release(row['events'],pending,prev,t,mode)
        tails[scope] = t,tail
        calls,leader,probs = infer(states,models,scope,t,batch,row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=calls,leader=leader,scores=probs)))
        sys.stdout.buffer.flush()
        if t==DENSE[-1]:
            states.close(scope)
            tails.pop(scope)


def input_rows(archive):
    rng = random.Random(8901)
    for n,r in enumerate(archive):
        events,_,_ = transform(r,'clean')
        perturbed,count = shift(events,'jitter',rng)
        yield r,[str(n),'aggregate'],perturbed


def measure(archive,mode,path):
    check(not path.exists(),'exists')
    saved = []
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker',mode]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker')
            for r,key,events in input_rows(archive):
                times = [ns(e['received_s']) for e in events]
                obs,first = [],0
                for t in DENSE:
                    last = bisect_left(times,ns(t)+WAITS[mode],lo=first)
                    row = dict(key=key,end=t,events=events[first:last],sources=SOURCES)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    check(ack['key']==key and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    obs.append([lag,*ack['calls']])
                    first = last
                saved.append([r['run_id'],obs])
                if len(saved)%72==0:
                    print(mode,len(saved),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with path.open('xb') as f:
        f.write(packet(dict(mode=mode,wait=WAITS[mode],selection=PIN,script=sha(Path(__file__)),
                            methods=METHODS,runs=saved)))


if __name__=='__main__':
    if sys.argv[1]=='--worker':
        with threadpool_limits(limits=1):
            serve(sys.argv[2])
    else:
        root,mode = sys.argv[1:]
        check(mode in WAITS,'mode')
        measure(runs(Path(root),'r06'),mode,HERE/(mode+'89_timing.json'))
