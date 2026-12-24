"""Oracle feasibility bounds for class thresholds. Never export fitted thresholds to inference."""
from bisect import bisect_left
from pathlib import Path
import sys
from cadence85 import HERE,P,GRID,PROFILES,PHASES,LIMIT,read,write,timeline,runs,check
from phase_replay.blind_windows import predictors
from phase_replay.replay import stream
from phase_replay.order_fit import SOURCES
from phase_replay.pace_check import PIN,frozen,PaceStream

FILES = {'ordered':P/'delivery_trace.json','background':P/'background_trace.json',
         'pace':HERE/'pace86_trace.json'}


def limits(rows, delivered):
    ceilings = []
    deficits = []
    for q in PHASES:
        truth = [row for row in rows if row[0]==q]
        needed = (4*len(truth)+4)//5
        check(needed>0,'unrepresented class')
        correct = sorted((p for _,leader,p,on_time in truth
                          if q==leader and (not delivered or on_time)),reverse=True)
        if needed>len(correct):
            deficits.append(dict(phase=q,n=len(truth),needed=needed,available=len(correct)))
            ceilings.append(None)
        else:
            ceilings.append(correct[needed-1])
    return ceilings,deficits


def assess(rows, ceilings, delivered):
    n,ok,bad = [[0]*6 for _ in range(3)]
    cm = [[0]*6 for _ in PHASES]
    for q,leader,p,on_time in rows:
        n[q] += 1
        if leader==6 or p<ceilings[leader]:
            continue
        if q==leader:
            ok[q] += int(on_time or not delivered)
        else:
            bad[q] += 1
            cm[q][leader] += 1
    check(all(5*c>=4*m for c,m in zip(ok,n)),'insufficient oracle')
    return dict(n=n,correct=ok,excluded=bad,wrong_by_prediction=cm,
                failed=[q for q in PHASES if 20*bad[q]>n[q]])


def diagnose(groups,delivered):
    local = {}
    for p,rows in groups.items():
        caps,gaps = limits(rows,delivered)
        local[p] = dict(caps=caps,deficits=gaps)
        if not gaps:
            local[p]['best'] = assess(rows,caps,delivered)
    if any(v['deficits'] for v in local.values()):
        return dict(per_profile=local,feasible=False,reason='too_few_correct_candidates')
    shared = list(map(min,zip(*(v['caps'] for v in local.values()))))
    results = {p:assess(rows,shared,delivered) for p,rows in groups.items()}
    uniform = {p:assess(rows,[min(shared)]*6,delivered) for p,rows in groups.items()}
    return dict(per_profile=local,caps=shared,shared=results,uniform=uniform,
                feasible=all(not v['failed'] for v in results.values()),
                feasible_uniform=all(not v['failed'] for v in uniform.values()))


def replay(root):
    data = runs(root,'r06')
    heads = predictors()
    model,params = frozen(PIN)['pace']
    heads['pace'] = model,PaceStream(**params)
    out = {}
    for name,(model,state) in heads.items():
        groups = {k:[] for k in PROFILES}
        log = read(FILES[name])['runs']
        for k,(record,(rid,obs)) in enumerate(zip(data,log,strict=True)):
            check(record['run_id']==rid and all(record['source_status'][s]=='available'
                  for s in SOURCES),'wrong observation')
            raw = stream(record)
            history = timeline(record,GRID,obs)
            scope = (str(k),'aggregate')
            pos = 0
            for i,end in enumerate(GRID):
                stop = bisect_left(raw,(end,),lo=pos)
                a = model.score(*state.cut(scope,end,raw[pos:stop],SOURCES))
                pos = stop
                call = a.possible[0] if len(a.possible)==1 else 6
                check(call==obs[i][1],'unmatched classification')
                leader = (max(PHASES,key=a.probabilities.__getitem__)
                          if a.reason in ('supported','uncertain') else 6)
                check((leader if max(a.probabilities)>=model.threshold else 6)==call,'threshold')
                arrival = history['arrivals'][i]
                timely = arrival<history['stops'][i] and arrival<=history['cuts'][i]+LIMIT
                groups[record['profile']].append((history['labels'][i],leader,max(a.probabilities),timely))
            state.close(scope)
        check(all(len(x)==8640 for x in groups.values()),'denominator')
        out[name] = dict(replayed=sum(map(len,groups.values())),cut=diagnose(groups,False),
                         delivery=diagnose(groups,True))
        for mode in ('cut','delivery'):
            s = out[name][mode]
            print(name,mode,s['feasible'],[(p,v['deficits'] or v['best']['failed'])
                            for p,v in s['per_profile'].items()],flush=True)
            print({p:v['failed'] for p,v in s.get('shared',{}).items()},flush=True)
    return out


if __name__=='__main__':
    dest = HERE/'limits86.json'
    result = replay(Path(sys.argv[1]))
    if sys.argv[2:]==['--write']:
        write(dest,result)
    else:
        check(result==read(dest),'changed oracle result')
