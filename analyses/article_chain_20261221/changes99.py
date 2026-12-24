"""Count actual phase changes in r06, including those with no scheduled opportunity."""
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import grid99 as grid
import score99 as stats
from audit98 import records
from score98 import MODES, START, HORIZON, PROFILES, read, require, schedule
from timed99 import timing
from cadence85 import changes
from phase_replay.blind_timing import evaluate

NAMES = ('control','late_extra','follow','online')
FIELDS = ('n','hit','paired','no_opportunity','held','held_with_followup','latest',
          'paired_latest','paired_held','wrong_after','unknown_after')


def empty():
    return Counter(dict.fromkeys(FIELDS,0))


def analyze(ts,qs,choices,arrivals):
    intervals = [(a,q,min(b,HORIZON)) for a,q,b in zip(ts,qs,[*ts[1:],HORIZON],strict=True)
                 if a<HORIZON]
    require(len(choices)==len(arrivals)==120 and all(a<b for a,b in zip(arrivals,arrivals[1:])),
            'clock')
    row = dict(cuts=[START*(i+1) for i in range(120)],calls=choices,arrivals=arrivals,segments=intervals)
    output = list(changes(row))
    spans = [(int(round(a)),int(round(b)),q) for a,q,b in intervals]
    separate = evaluate(spans,choices,[(a,a) for a in arrivals])
    require(len(output)==separate['changes'] and sum(r['paired'] for r in output)==separate['paired_lower']
            and sum(r['hit'] for r in output)==separate['transition_lower'],'timing recount')
    return [(prior[1],v) for prior,v in zip(intervals[:-1],output,strict=True)]


def summarize(mode,truth):
    tables = {m:dict(total=empty(),by_profile={p:empty() for p in PROFILES},
                     by_phase=[empty() for _ in range(6)],switch45=empty(),switch34=empty()) for m in NAMES}
    doc = read(mode+'99_online')
    old = read(mode+'98_trace')
    require(doc['prior']==stats.sha(stats.HERE/(mode+'98_trace.json')) and
            stats.sha(stats.HERE/(mode+'99_online.json'))==read(mode+'99_online_result')['trace'],'inputs')
    seen = set()
    for (uid,log),(other,raw) in zip(old['runs'][36:],doc['runs'][36:],strict=True):
        require(uid==other and uid not in seen,'record')
        seen.add(uid)
        p,ts,qs,_ = truth[uid]
        times = schedule(log)
        sequences = {m:[grid.choose(log,j,m) for j in range(0,len(log),4)] for m in grid.NAMES}
        for m in NAMES:
            seq = sequences['follow' if m=='online' else m]
            if m=='online':
                verified,_ = timing(raw,seq)
                arrivals = [r[3] for r in verified]
            else:
                arrivals = [times[i] for i,q in seq]
            options = [q for i,q in seq]
            t = tables[m]
            for prev,r in analyze(ts,qs,options,arrivals):
                counts = {k:int(r[k]) for k in FIELDS[1:]}
                counts['n'] = 1
                t['total'].update(counts)
                t['by_profile'][p].update(counts)
                t['by_phase'][r['q']].update(counts)
                if (prev,r['q']) in ((4,5),(3,4)):
                    t[f"switch{prev}{r['q']}"].update(counts)
    require(set(truth)==seen and all(t['total']['n']==2594 for t in tables.values()),'denominator')
    return tables


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    truth = records(Path(folder),'r06')
    results = {m:summarize(m,truth) for m in MODES}
    stats.write('changes99_result',results,args)
    for k,row in results.items():
        print(k,[(m,v['total']['hit'],v['total']['paired'],v['switch45']['hit']) for m,v in row.items()])
