"""Second, explicitly retrospective comparison, scored on saved exchange clocks."""
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score99 as stats
from refresh99 import need_zero
from audit98 import records
from score98 import MODES, START, STEP, HORIZON, PROFILES, read, require, schedule

# fixed delay for q4, check returns to 0, try once more when uncertain, also check q3
VARIANTS = {'early':(False,False,False,False),'late':(True,False,False,False),
            'early0':(False,True,False,False),'late0':(True,True,False,False),
            'candidate':(False,True,True,False),'late_extra':(True,True,True,False),
            'candidate34':(False,True,True,True)}


def vote(mode, before, samples, onset):
    """Parameter before holds at most four preceding raw decisions, excluding this sample."""
    fixed,back,extra,third = VARIANTS[mode]
    q = samples[-1]
    observed = set(samples)-{6}
    monitor = 4 in observed or (third and 3 in observed)
    check_return = back and q==0 and need_zero(before)
    if len(samples)==1:
        return q if q!=6 and q==onset and not monitor and not check_return else None
    if len(observed)>1 and (monitor or len(samples)==3):
        return 6
    if len(samples)==2:
        if monitor:
            return q if not fixed and q!=6 and samples[-2]==q==onset else None
        if check_return and (samples[-2]!=0 or onset!=0):
            return None
        return None if q==6 and extra else q
    if monitor:
        return q if samples[-2]==q else 6
    if check_return and samples[-2]!=0:
        return 6
    return q if q==onset else 6


def choices(log,mode):
    last = []
    pending = []
    out = []
    for i,raw in enumerate(log):
        if i%4==0 or pending:
            pending.append(raw[3])
            decision = vote(mode,last,pending,raw[4])
            if decision is not None or i+1==len(log):
                out.append((i,decision if decision is not None else 6))
                pending = []
        last = last[-3:]+[raw[3]]
    require(len(out)==(len(log)+3)//4,'lost query')
    return out


def evaluate(mode,truth,baseline):
    old = read(mode+'98_trace')
    require(stats.sha(stats.HERE/(mode+'98_trace.json'))==baseline['trace'],'trace')
    profiles = {p:{m:stats.blank() for m in VARIANTS} for p in PROFILES}
    seen = set()
    for uid,log in old['runs'][36:]:
        require(uid not in seen,'duplicate')
        seen.add(uid)
        p,ts,qs,routine = truth[uid]
        times = schedule(log)
        control = stats.replay(log,'control')
        for m,table in profiles[p].items():
            for j,((i,call),(ref,other)) in enumerate(zip(choices(log,m),control,strict=True)):
                t = (j+1)*START
                key = stats.bisect_left(ts,t)-1
                end = min(ts[key+1],HORIZON) if key+1<len(ts) else HORIZON
                base = stats.verdict(qs[key],times[ref],t,end,other)
                stats.score(table,ts,qs,t,times[i],call,routine,i-4*j,HORIZON,base)
    require(seen==set(truth),'population')
    totals = {m:Counter() for m in VARIANTS}
    for methods in profiles.values():
        for m,table in methods.items():
            totals[m].update(stats.finish(table))
    for c in totals.values():
        control = baseline['totals']['control']
        require(c['hit']==control['hit']+c['gained']-c['lost'] and
                c['wrong']==control['wrong']+c['new_wrong']-c['removed_wrong'],'control')
    return dict(profiles=profiles,totals=totals,trace=baseline['trace'])


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    truth = records(Path(folder),'r06')
    base = read('score99_result')['r06']
    results = {m:evaluate(m,truth,base[m]) for m in MODES}
    totals = {m:Counter() for m in VARIANTS}
    for v in results.values():
        for m,c in v['totals'].items():
            totals[m].update(c)
    stats.write('vote99_result',dict(r06=results,totals=totals),args)
    for m,c in totals.items():
        print(m,*[c[k] for k in ('pass_both','hit','wrong','use_wrong','early5_hit','early5_wrong')])
