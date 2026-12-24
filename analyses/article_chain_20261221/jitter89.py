"""Additional sensitivity check after the predeclared comparison. No machine timing."""
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from risk89 import (load,PIN,RiskStream,SOURCES,transform,slices,infer,METHODS,sha,
                    check,threadpool_limits,HERE,read,write,match,PROFILES,DENSE,macro_f1)
from cadence85 import runs,targets

CONDITIONS = ('constant25','constant26','jitter','blocks')


def shift(events,mode,rng):
    # Copies only. Neither labels nor scenario values are used to choose delays.
    check(mode in CONDITIONS,'unknown delay')
    drift = [rng.randint(0,50000) for _ in range(49)] if mode=='blocks' else []
    moved = []
    for i,e in enumerate(events):
        if mode=='blocks':
            us = drift[int(2*e['received_s'])]
        elif mode=='jitter':
            us = rng.randint(0,50000)
        else:
            us = 25000 if mode=='constant25' else 26000
        moved.append((e['received_s']+us/1e6,i,e))
    tags = sorted(moved)
    return [dict(e,received_s=t) for t,i,e in tags],sum(i!=j for j,(_,i,_) in enumerate(tags))


def stats(matrix):
    n = list(map(sum,matrix))
    good = [row[i] for i,row in enumerate(matrix)]
    unsure = [row[6] for row in matrix]
    wrong = [v-g-u for v,g,u in zip(n,good,unsure)]
    return dict(confusion=matrix,correct=sum(good),n=sum(n),wrong=sum(wrong),unknown=sum(unsure),
                false_routine=sum(x[0] for x in matrix[1:]),false_active=sum(matrix[0][1:6]),
                macro_f1=macro_f1(matrix),correct_by_phase=good,wrong_by_phase=wrong,
                unknown_by_phase=unsure)


def matrix():
    return [[0]*7 for _ in range(6)]


def compare(archive,mode):
    rng = random.Random(8901)
    head,models = load(PIN)
    state = RiskStream(head)
    groups = {p:{m:matrix() for m in METHODS} for p in PROFILES}
    total = {m:matrix() for m in METHODS}
    changed = event_count = 0
    for n,r in enumerate(archive):
        scope = ('aggregate',str(n))
        raw,grid,_ = transform(r,'clean')
        events,k = shift(raw,mode,rng)
        event_count += len(events)
        changed += k
        decisions = [infer(state,models,scope,t,b,SOURCES)[0] for t,b in slices(events,grid)]
        state.close(scope)
        # Cut only. No eligibility claim about timing.
        for (q,_),calls in zip(targets(r,DENSE[::4]),decisions[::4],strict=True):
            for m,call in zip(METHODS,calls):
                groups[r['profile']][m][q][call] += 1
                total[m][q][call] += 1
    return dict(mode=mode,seed=8901,selection=PIN,script=sha(Path(__file__)),
                events=event_count,reordered_positions=changed,
                all={m:stats(c) for m,c in total.items()},
                groups={p:{m:stats(c) for m,c in by.items()} for p,by in groups.items()})


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in CONDITIONS and flags in ([],['--write']),'mode')
    dest = HERE/(mode+'89.json')
    with threadpool_limits(limits=1):
        output = compare(runs(Path(root),'r06'),mode)
    if flags:
        write(dest,output)
    else:
        match(output,read(dest))
    for k,s in output['all'].items():
        print(mode,k,s['correct'],s['wrong'],s['false_routine'],s['false_active'])
