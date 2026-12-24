"""Retrospective limits and error attribution. Never an input to a detector."""
from bisect import bisect_left
from collections import Counter
from measure88 import (HERE,GRID,DENSE,check,sys,Path,stream,frames,PIN,frozen,runs)
from cadence85 import PROFILES,PHASES,read,write,LIMIT,timeline,ns
from limits86 import diagnose


def analyze(archive):
    groups = {p:[] for p in PROFILES}
    by_age = {p:[{k:Counter() for k in ('early','middle','late')} for q in PHASES] for p in PROFILES}
    changes = {p:Counter() for p in PROFILES}
    log = read(HERE/'relative88_trace.json')
    head,cfg = frozen(PIN)['relative']
    for r,(rid,obs) in zip(archive,log['runs'],strict=True):
        check(rid==r['run_id'],'run mismatch')
        # Preserve any waiting caused by intermediate 50 ms cuts.
        row = timeline(r,DENSE,obs)
        spans = row['segments']
        starts = [x[0] for x in spans]
        raw = stream(r)
        stamps = [ns(t) for t,_ in raw]
        p = r['profile']
        decisions = [head.score(*f) for f in frames(raw,cfg)]
        for i,d in zip(range(0,len(DENSE),4),decisions,strict=True):
            t,q,call = (row[k][i] for k in ('cuts','labels','calls'))
            check((d.possible[0] if len(d.possible)==1 else 6)==call,'inconsistent score')
            j = bisect_left(starts,t)-1
            a,truth,b = spans[j]
            check(truth==q and a<t<=b,'interval')
            timely = row['arrivals'][i]<b and row['arrivals'][i]<=t+LIMIT
            leader = max(PHASES,key=d.probabilities.__getitem__) if d.reason in ('supported','uncertain') else 6
            groups[p].append((q,leader,max(d.probabilities),timely))
            phase_age = t-a
            age = 'early' if phase_age<=200000000 else 'middle' if phase_age<=800000000 else 'late'
            z = by_age[p][q][age]
            prev = spans[j-1][1] if j else None
            wrong = call not in (q,6)
            no_event = bisect_left(stamps,t)==bisect_left(stamps,a)
            z.update(n=1,leader_correct=int(leader==q),correct=int(call==q),wrong=int(wrong),
                     unknown=int(call==6),wrong_previous=int(wrong and call==prev),
                     wrong_no_arrival=int(wrong and no_event),unknown_leader_correct=int(call==6 and leader==q))
            if q==2 and call==1:
                changes[p].update(q2_as_q1=1,preceded_by_q1=int(prev==1),
                                  no_new_event=int(no_event),early=int(age=='early'))
    return dict(by_age=by_age,q2=changes,cut=diagnose(groups,False),delivery=diagnose(groups,True))


if __name__=='__main__':
    data = analyze(runs(Path(sys.argv[1]),'r06'))
    dest = HERE/'diagnosis88.json'
    if sys.argv[2:]==['--write']:
        write(dest,data)
    else:
        check(read(dest)==data,'diagnosis mismatch')
    print(data['q2'])
    for k in ('cut','delivery'):
        slow = data[k]['per_profile']['slower_agent']
        print(k,data[k]['feasible'],slow['deficits'] or slow['best']['excluded'])
