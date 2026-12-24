"""Passive replay. The estimator never sees tasks' labels or a future message."""
from bisect import bisect_left,bisect_right
import subprocess
import time
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure88 import (GRID,PIN,HERE,RecoveryStream,frozen,runs,check,json,packet)
from phase_observations import observe
from phase_replay.order_delivery import sanitize
from phase_replay.recovery_fit import SOURCES,frames,threadpool_limits
from cadence85 import timeline,windows,changes,read,write,ns,PROFILES

WAIT = {'receipt':0,'occurrence':51_000_000}


def project(batch,pending,start,stop,wait):
    """Batch contains only new deliveries. A receipt exactly on the cut is deferred."""
    cutoff = ns(stop)+wait
    prior = ns(start)+(wait if start else 0)
    events = list(pending)
    for event in batch:
        received,code = observe(event)
        check(prior<=ns(received)<cutoff,'outside receipt interval')
        if wait:
            check(ns(received)-ns(event['occurred_s'])<=wait,'event outside delay bound')
        prior = ns(received)
        t = event['occurred_s'] if wait else received
        check(t>=start,'late event beyond assumed bound')
        events.append((t,code))
    events.sort(key=lambda pair:pair[0])
    i = bisect_left(events,(stop,))
    return events[:i],events[i:]


def serve(mode):
    head,cfg = frozen(PIN)['relative']
    state = RecoveryStream(**cfg)
    pending = {}
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','window','events','sources'},'input')
        scope = tuple(row['key'])
        i = row['window']
        batch,tail = project(row['events'],pending.get(scope,[]),i*.2,GRID[i],WAIT[mode])
        pending[scope] = tail
        answer = head.score(*state.cut(scope,GRID[i],batch,row['sources']))
        sys.stdout.buffer.write(packet(dict(key=scope,window=i,possible=answer.possible,
                                            probabilities=answer.probabilities,reason=answer.reason)))
        sys.stdout.buffer.flush()
        if i==len(GRID)-1:
            state.close(scope)
            pending.pop(scope)


def delayed(record):
    events = sorted(map(sanitize,record['events']),key=lambda e:e['received_s'])
    for event in events:
        event['received_s'] += .050
    return events


def measure(data,mode,dest):
    check(not dest.exists(),'trace already exists')
    rows = []
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker',mode]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker')
            for n,r in enumerate(data):
                events = delayed(r)
                times = [ns(e['received_s']) for e in events]
                flags = {s:r['source_status'][s]=='available' for s in SOURCES}
                check(all(flags.values()),'source unavailable')
                obs = []
                first = 0
                for i,t in enumerate(GRID):
                    end = bisect_left(times,ns(t)+WAIT[mode],lo=first)
                    row = dict(key=[str(n),'aggregate'],window=i,events=events[first:end],sources=flags)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    answer = json.loads(p.stdout.readline())
                    check(answer['key']==row['key'] and answer['window']==i,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    values = answer['possible']
                    check(values==list(range(6)) or len(values)==1,'answer')
                    obs.append([lag,values[0] if len(values)==1 else 6])
                    first = end
                rows.append([r['run_id'],obs])
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with dest.open('xb') as f:
        f.write(packet(dict(mode=mode,added_ns=50_000_000,wait_ns=WAIT[mode],selection=PIN,runs=rows)))


def check_calls(record,head,cfg,mode,obs):
    events = delayed(record)
    if mode=='occurrence':
        check(all(ns(e['received_s'])-ns(e['occurred_s'])<=WAIT[mode] for e in events),'bound')
    pairs = sorted(((e['occurred_s'] if mode=='occurrence' else e['received_s'],observe(e)[1])
                    for e in events),key=lambda p:p[0])
    for entry,(_,call) in zip(frames(pairs,cfg),obs,strict=True):
        phases = head.score(*entry).possible
        check((phases[0] if len(phases)==1 else 6)==call,'disagrees with direct projection')


def summarize(rows):
    at = [[0]*7 for _ in range(6)]
    joint = [[0]*3 for _ in range(3)]
    changed = 0
    wrong_routine_after_change = 0
    endpoints = [dict(n=0,latest=0,first=0,no_opportunity=0) for _ in range(6)]
    for row in rows:
        starts = [a for a,_,_ in row['segments']]
        for t,call,q in zip(row['arrivals'],row['calls'],row['labels'],strict=True):
            if t<row['cuts'][-1]:
                ref = row['segments'][bisect_right(starts,t)-1][1]
                at[ref][call] += 1
                changed += int(q!=ref)
                wrong_routine_after_change += int(q==0 and ref!=0 and call==0)
                def outcome(label):
                    return 2 if call==6 else int(call!=label)
                joint[outcome(q)][outcome(ref)] += 1
        for change in changes(row):
            dest = endpoints[change['q']]
            dest['n'] += 1
            for key in ('latest','first','no_opportunity'):
                dest[key] += int(change['hit' if key=='first' else key])
    a = windows(rows)
    a.update(false_routine=sum(x[0] for x in a['confusion'][1:]),
             false_active=sum(a['confusion'][0][1:6]),correct=sum(x[q] for q,x in enumerate(a['confusion'])))
    n = sum(map(sum,at))
    unknown = sum(x[6] for x in at)
    ok = sum(x[q] for q,x in enumerate(at))
    per_class = []
    for q,c in enumerate(at):
        total = sum(c)
        err = total-c[q]-c[6]
        per_class.append(dict(q=q,n=total,correct=c[q],excluded=err,unknown=c[6],
                              met=bool(total and 5*c[q]>=4*total and 20*err<=total)))
    check(sum(map(sum,joint))==n and joint[0][0]+joint[1][0]==ok,'cross table')
    return dict(cut=a,changes=endpoints,
                at_use=dict(n=n,beyond_horizon=a['n']-n,confusion=at,unknown=unknown,
                            at_cut_vs_at_use=joint,changed_state=changed,classes=per_class,
                            stale_routine=wrong_routine_after_change,
                            correct=ok,wrong=n-unknown-ok,false_routine=sum(x[0] for x in at[1:]),
                            false_active=sum(at[0][1:6])))


def review(archive,mode,log):
    check((log['mode'],log['added_ns'],log['wait_ns'],log['selection'])==
          (mode,50_000_000,WAIT[mode],PIN),'trace configuration')
    groups = {p:[] for p in PROFILES}
    head,cfg = frozen(PIN)['relative']
    for r,(rid,obs) in zip(archive,log['runs'],strict=True):
        check(rid==r['run_id'],'run mismatch')
        check_calls(r,head,cfg,mode,obs)
        row = timeline(r,GRID,obs)
        # Uniform wait shifts all releases by the same amount, including the first.
        row['arrivals'] = [t+WAIT[mode] for t in row['arrivals']]
        groups[r['profile']].append(row)
    checks = {p:summarize(g) for p,g in groups.items()}
    if not WAIT[mode]:
        baseline = read(HERE/'relative88_stress.json')
        for p in groups:
            check(checks[p]['cut']['confusion']==baseline[p]['late']['confusion'],'baseline')
    return dict(profiles=checks,all=summarize([r for rows in groups.values() for r in rows]))


if __name__=='__main__':
    if sys.argv[1]=='--worker':
        serve(sys.argv[2])
    else:
        archive = runs(Path(sys.argv[1]),'r06')
        mode = sys.argv[2]
        path = HERE/(mode+'88_delay_trace.json')
        dest = HERE/(mode+'88_delivery.json')
        new = sys.argv[3:]==['--measure']
        if new:
            measure(archive,mode,path)
        with threadpool_limits(limits=1):
            result = review(archive,mode,read(path))
        if new or sys.argv[3:]==['--score']:
            write(dest,result)
        else:
            check(result==read(dest),'summary')
        res = result['all']
        print(mode,res['cut']['false_routine'],sum(res['cut']['timely']),res['at_use']['wrong'],
              sum(x['latest'] for x in res['changes']),res['changes'][0])
