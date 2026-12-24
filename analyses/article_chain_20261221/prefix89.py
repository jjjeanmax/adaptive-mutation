"""Passive prefix reconstruction. Later arrivals do not revise earlier decisions."""
from pathlib import Path
import sys
import time
import subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
from buffer89 import (input_rows,load,PIN,read,sha,check,RiskStream,
                      SOURCES,ns,infer,METHODS,HERE,DENSE,PROFILES,runs,json,packet,observe,
                      timeline,threadpool_limits,match,write)
from verify_buffer89 import evaluate
from measure89 import slices
from phase_order import _project,_groups,_code
from phase_background import fragments,recent
from phase_recovery import recency
from phase_risk import History


class Prefix:
    """Retain two seconds of already received observations, ordered by source time."""
    def __init__(self,head):
        self.model,settings = head
        self.lookup = RiskStream(head).base.lookup
        check(settings['relative'],'requires relative variant')
        self.rows = {}

    def close(self,key):
        self.rows.pop(key,None)

    def cut(self,key,t,batch,flags):
        check(type(key) is tuple and len(key)==2 and all(type(k) is str and k for k in key),'key')
        check(type(flags) is dict and flags.keys()==SOURCES.keys()
              and all(type(v) is bool for v in flags.values()),'sources')
        i,h,health,fresh = self.rows.get(key,(0,[],0,None))
        tick = i+1 if i else 4
        check(t==tick*.05,'skipped cut')
        last = i*.05
        added = []
        for e in batch:
            stamp,j = observe(e)
            check(last<=stamp<t,'invalid receipt')
            last = stamp
            added.append((e['occurred_s'],_code(j,False),stamp))
        if not all(flags.values()):
            self.rows[key] = tick,[],tick+16,None
            return self.model.score({},'missing_source'),None,None
        left = round(t-2.,10)
        h = sorted((x for x in h+added if x[0]>=left),key=lambda x:x[0])
        if tick<health:
            self.rows[key] = tick,h,health,None
            return self.model.score({},'recovering'),None,None
        if not h or h[-1][0]<(tick-4)*.05:
            self.rows[key] = tick,h,health,None
            return self.model.score({},'empty_window'),None,None
        history = [(a,b) for a,b,_ in h]
        lo = round(t-.8,10)
        seq = [v for v in history if v[0]>=lo]
        groups = _groups(seq,.02)
        x = _project(seq,t,gap=.02,span=.6,ordered=True)
        x.update(recent(groups,t,'all_'))
        x.update(recent((p for g in groups for p in fragments(g,self.lookup)),t,'residual_'))
        x.update(recency(history,t,self.lookup,True))
        pred = self.model.score(x,'observed')
        if pred.reason not in ('supported','uncertain'):
            self.rows[key] = tick,h,health,None
            return pred,None,None
        p = pred.probabilities
        leader = max(range(6),key=p.__getitem__)
        occurred,_,received = h[-1]
        margin = p[leader]-sorted(p)[-2]
        row = [p[leader],margin,t-occurred,received-occurred]+[float(leader==q) for q in range(6)]
        ends = [part[-1][0] for group in _groups(history,.02) for part in fragments(group,self.lookup)]
        fresh = fresh or History()
        row += fresh.append(leader,p,ends,t)
        self.rows[key] = tick,h,health,fresh
        return pred,leader,row


def serve():
    head,models = load(PIN)
    states = Prefix(head)
    print('"ready"',flush=True)
    for line in sys.stdin.buffer:
        row = json.loads(line)
        check(set(row)=={'key','end','events','sources'},'fields')
        scope,t = tuple(row['key']),row['end']
        calls,leader,probs = infer(states,models,scope,t,row['events'],row['sources'])
        sys.stdout.buffer.write(packet(dict(key=scope,end=t,calls=calls,leader=leader,scores=probs)))
        sys.stdout.buffer.flush()
        if t==DENSE[-1]:
            states.close(scope)


def measure(archive,path):
    check(not path.exists(),'exists')
    saved = []
    cmd = [sys.executable,'-I','-B',str(Path(__file__).resolve()),'--worker']
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            check(json.loads(p.stdout.readline())=='ready','worker')
            for r,key,events in input_rows(archive):
                obs = []
                for t,batch in slices(events,DENSE):
                    row = dict(key=key,end=t,events=batch,sources=SOURCES)
                    before = time.perf_counter_ns()
                    p.stdin.write(packet(row))
                    p.stdin.flush()
                    ack = json.loads(p.stdout.readline())
                    check(ack['key']==key and ack['end']==t,'mismatched answer')
                    lag = time.perf_counter_ns()-before
                    obs.append([lag,*ack['calls']])
                saved.append([r['run_id'],obs])
                if len(saved)%72==0:
                    print('prefix',len(saved),flush=True)
        finally:
            p.stdin.close()
        check(p.wait(timeout=20)==0,'worker exit')
    with path.open('xb') as f:
        f.write(packet(dict(selection=PIN,script=sha(Path(__file__)),methods=METHODS,runs=saved)))


def analyze(archive,path,verify):
    log = read(path)
    check((log['script'],log['selection'],log['methods'])==
          (sha(Path(__file__)),PIN,list(METHODS)),'trace')
    head,models = load(PIN)
    state = Prefix(head)
    out = {m:{p:[] for p in PROFILES} for m in METHODS}
    for (r,scope,raw),(rid,obs) in zip(input_rows(archive),log['runs'],strict=True):
        check(r['run_id']==rid,'trace identity')
        if verify:
            for (t,batch),(lag,*calls) in zip(slices(raw,DENSE),obs,strict=True):
                actual,_,_ = infer(state,models,tuple(scope),t,batch,SOURCES)
                check(actual==calls,'offline projection')
            state.close(tuple(scope))
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        for i,m in enumerate(METHODS):
            out[m][r['profile']].append(dict(row,calls=[v[1+i] for v in obs]))
    output = dict(trace=sha(path),selection=PIN,mode='prefix',wait=0,all={},profiles={})
    for m,by in out.items():
        profile = {p:evaluate(part) for p,part in by.items()}
        s = evaluate([r for part in by.values() for r in part])
        s['cut_passes'] = sum(len(z['cut']['pass_both']) for z in profile.values())
        s['use_passes'] = sum(v['met'] for z in profile.values() for v in z['at_use']['classes'])
        output['profiles'][m] = profile
        output['all'][m] = s
    return output


if __name__=='__main__':
    if sys.argv[1:] == ['--worker']:
        with threadpool_limits(limits=1):
            serve()
    else:
        root,*flags = sys.argv[1:]
        check(flags in ([],['--measure']),'flags')
        archive = runs(Path(root),'r06')
        path = HERE/'prefix89_timing.json'
        target = HERE/'prefix89_check.json'
        if flags:
            measure(archive,path)
        with threadpool_limits(limits=1):
            output = analyze(archive,path,not flags)
        if flags:
            write(target,output)
        else:
            match(output,read(target))
        for k,r in output['all'].items():
            print(k,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),r['at_use']['wrong'])
