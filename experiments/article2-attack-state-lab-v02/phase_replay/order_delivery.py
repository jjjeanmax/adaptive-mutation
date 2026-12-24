"""One local subprocess receives only a scoped window of raw event projections.

Timed from start of the caller's encoding to a parsed response with matching
identity, including both pipe transfers. This does not time the original sensor.
"""
from bisect import bisect_left
from collections import Counter
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from phase_replay.order_check import load, GRID, PROFILES, SOURCES, targets, runs, check, write
from phase_order import SequenceStream
from phase_observations import observe


def packet(data):
    return json.dumps(data, allow_nan=False, separators=(',',':')).encode('ascii')+b'\n'


def receive():
    models, _ = load()
    model, settings = models['ordered']
    state = SequenceStream(**settings)
    sys.stdout.buffer.write(packet('ready'))
    sys.stdout.buffer.flush()
    for line in sys.stdin.buffer:
        payload = json.loads(line)
        check(set(payload) == {'key','end','events','sources'}, 'unexpected input')
        scope = tuple(payload['key'])
        end = payload['end']
        row, status = state.cut(scope, end, map(observe,payload['events']),payload['sources'])
        answer = model.score(row,status)
        value = dict(key=scope,end=end,phases=answer.possible,
                     reason=answer.reason,probabilities=answer.probabilities)
        sys.stdout.buffer.write(packet(value))
        sys.stdout.buffer.flush()
        if end == GRID[-1]:
            state.close(scope)


def sanitize(event):
    fields = ['source', 'occurred_s', 'received_s']
    fields += dict(http=['method','bytes','status'], flow=['bytes'], auth=['success'])[event['source']]
    return {k:event[k] for k in fields}


def replay_one(p, uid, r):
    # All visible records are sanitized before timing. No label crosses the pipe.
    events = sorted(map(sanitize,r['events']),key=lambda e:e['received_s'])
    arrivals = [e['received_s'] for e in events]
    start = 0
    trace = []
    sources = {k:r['source_status'][k]=='available' for k in SOURCES}
    for end in GRID:
        stop = bisect_left(arrivals, end, lo=start)
        body = dict(key=[str(uid),'aggregate'],end=end,events=events[start:stop],sources=sources)
        sent = time.perf_counter_ns()
        p.stdin.write(packet(body))
        p.stdin.flush()
        ack = json.loads(p.stdout.readline())
        check(ack['key']==body['key'] and ack['end']==end, 'unmatched answer')
        received = time.perf_counter_ns()
        check(0 < received-sent, 'timer')
        choices = ack['phases']
        check(choices==list(range(6)) or (len(choices)==1 and choices[0] in range(6)), 'answer')
        trace.append([received-sent, choices[0] if len(choices)==1 else 6])
        start = stop
    return trace


def quantile(values, q):
    return sorted(values)[(len(values)*q-1)//100]


def measure(root, trace_file):
    held = runs(root,'r06')
    log = dict(kind='offline.local.process.roundtrip.v1',python=platform.python_version(),
               os=platform.system(), timer=time.get_clock_info('perf_counter').implementation, runs=[])
    with subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker'],
                          stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker not ready')
            for n, r in enumerate(held):
                log['runs'].append([r['run_id'], replay_one(p,n,r)])
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0, 'worker failed')
    with trace_file.open('xb') as f:
        f.write(packet(log))
    return log


def verify(root, log):
    previous = json.loads((HERE/'order_result.json').read_bytes())
    rows = runs(root,'r06')
    check(log['kind']=='offline.local.process.roundtrip.v1' and len(rows)==len(log['runs'])==216,
          'population')
    results = {}
    for profile in PROFILES:
        planned = [[0]*7 for _ in range(6)]
        times = []
        timely = [0]*6
        crossed = 0
        pairs = 0
        within = 0
        for r,(rid,obs) in zip(rows,log['runs']):
            check(rid==r['run_id'] and len(obs)==120,'unknown run')
            if r['profile'] != profile:
                continue
            truth = sorted(r['truth'],key=lambda x:x['time_s'])
            changes = [b['time_s'] for a,b in zip(truth,truth[1:])
                       if a['state']!=b['state'] and b['time_s']<GRID[-1]]
            arrivals = []
            for (lag,call),end,(q,_) in zip(obs,GRID,targets(r,GRID)):
                check(type(lag) is int and lag>0 and type(call) is int and 0<=call<=6,'bad record')
                times.append(lag)
                planned[q][call] += 1
                delivered = end + lag/1.e9
                arrivals.append(delivered)
                future = next((t for t in changes if t>=end), GRID[-1])
                # The last cut has no observable follow-up. Count it in the denominator only.
                if delivered >= future:
                    crossed += int(end<GRID[-1])
                elif lag <= 250_000_000 and call==q:
                    timely[q] += 1
            for i,t in enumerate(changes):
                pairs += 1
                dest = next(e['state'] for e in truth if e['time_s']==t)
                stop = changes[i+1] if i+1<len(changes) else GRID[-1]
                within += int(any(t<end and delivered<stop and delivered-t<=.25 and call==dest
                                  for end,delivered,(_,call) in zip(GRID,arrivals,obs)))
        baseline = previous[profile]['methods']['ordered']['all']
        check(planned==baseline['confusion'],'replay mismatch')
        results[profile] = dict(n=len(times),ns_p50=quantile(times,50),ns_p95=quantile(times,95),
            ns_p99=quantile(times,99),ns_max=max(times),within_250ms=sum(n<=250_000_000 for n in times),
            last_censored=72,other_crossings=crossed,
            timely_same_state=timely,transitions=pairs,delivered_250ms_before_next=within,
            pass_phase=[q for q,row in enumerate(planned)
                        if 5*timely[q]>=4*sum(row) and 20*(sum(row)-row[q]-row[6])<=sum(row)])
    return results


if __name__ == '__main__':
    if sys.argv[1]=='--worker':
        receive()
    else:
        root = Path(sys.argv[1])
        log_path = HERE/'delivery_trace.json'
        if len(sys.argv)>2:
            log_path = Path(sys.argv[2])
            data = measure(root,log_path)
        else:
            data = json.loads(log_path.read_bytes())
        result = verify(root,data)
        if len(sys.argv)>2:
            write(Path(sys.argv[3]),result)
        else:
            check(result==json.loads((HERE/'delivery_result.json').read_bytes()),'delivery counts changed')
        print(result)
