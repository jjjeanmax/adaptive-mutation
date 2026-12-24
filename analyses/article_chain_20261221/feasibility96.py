"""Optimistic feasibility certificate, not a threshold selection procedure.

Each phase may have its own minimum confidence. Below it the rule can keep
all phases, but may not substitute another winner. Both clocks count.
All co-leaders after rounding may be treated as true, and no tie at the
boundary is a forced error. Therefore impossibility also covers the
unrounded probabilities that generated this trace.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit91 import check, runs, read, HERE, PROFILES, HORIZON, DUE
from score96 import START, STEP, MODES, schedule

NAMES = ('instant','duration')
CLOCKS = ('cut','use')


class Evidence:
    def __init__(self):
        self.n = 0
        self.correct = []
        self.errors = []

    def see(self,q,p,timely):
        self.n += 1
        peak = max(p)
        if peak<0:
            return
        if p[q]==peak:
            if timely:
                self.correct.append(peak)
        elif p.count(peak)==1:
            self.errors.append((p.index(peak),peak))

    def limit(self):
        check(self.n>0)
        need = (4*self.n+4)//5
        return dict(n=self.n,required=need,possible=len(self.correct),
                    last=sorted(self.correct,reverse=True)[need-1] if len(self.correct)>=need else None,
                    allowed=self.n//20)

    def forced(self,limits):
        # Even if the unrounded scores differ inside one ppm bin, a score in a
        # strictly higher rounded bin must have been at least as large.
        return Counter(winner for winner,peak in self.errors
                       if winner in limits and peak>limits[winner])


def collect(root):
    from measure96 import sha, PIN
    records = runs(root)
    out = {m:{} for m in NAMES}
    for mode in MODES:
        d = read(mode+'96_trace')
        ref = read(mode+'96_result')
        check(sha(HERE/(mode+'96_trace.json'))==ref['trace'] and d['selection']==PIN and
              d['mode']==mode and d['methods'][:2]==['recurrence','duration'])
        logs = dict(d['runs'][36:])
        check(len(d['runs'])==252 and set(logs)==set(records))
        for uid,log in logs.items():
            profile,ts,qs = records[uid]
            arrivals = schedule(log)
            for i in range(0,len(log),4):
                t = START+STEP*i
                at = arrivals[i]
                j = bisect_left(ts,t)-1
                check(j>=0)
                stop = min(HORIZON,ts[j+1]) if j+1<len(ts) else HORIZON
                observations = [('cut',qs[j],at<stop and at<=t+DUE)]
                if at<HORIZON:
                    observations.append(('use',qs[bisect_right(ts,at)-1],at<=t+DUE))
                for clock,q,ontime in observations:
                    key = (mode,profile,clock,q)
                    for index,m in enumerate(NAMES):
                        if key not in out[m]:
                            out[m][key] = Evidence()
                        c = out[m][key]
                        c.see(q,log[i][5+index*6:11+index*6],ontime)
        for m in NAMES:
            for profile in PROFILES:
                for q,c in enumerate(ref['profiles'][profile][m]):
                    for clock,prefix in zip(CLOCKS,('','use_'),strict=True):
                        check(out[m][mode,profile,clock,q].n==c[prefix+'n'])
    return out


def certificate(cells):
    details = {key:obs.limit() for key,obs in cells.items()}
    class_max = {}
    for key,c in details.items():
        q = key[-1]
        if c['last'] is not None:
            class_max[q] = min(class_max.get(q,1000000),c['last'])
    rows = []
    for key in sorted(details):
        mode,profile,clock,q = key
        local = {k[-1]:c['last'] for k,c in details.items() if k[:3]==key[:3] and c['last'] is not None}
        forced = cells[key].forced(class_max)
        within = cells[key].forced(local)
        info = details[key]
        rows.append(dict(mode=mode,profile=profile,clock=clock,phase=q,**info,
                         forced=sum(forced.values()),by_winner={str(k):v for k,v in forced.items()},
                         within=sum(within.values()),within_by_winner={str(k):v for k,v in within.items()}))
    return dict(max_ppm_to_keep_coverage={str(k):v for k,v in class_max.items()},
                insufficient=sum(r['last'] is None for r in rows),
                incompatible=sum(r['forced']>r['allowed'] for r in rows),
                local_incompatible=sum(r['within']>r['allowed'] for r in rows),
                checks=len(rows),rows=rows)


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    results = {m:certificate(c) for m,c in collect(Path(root)).items()}
    if flags:
        with (HERE/'feasibility96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(results,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(read('feasibility96')==results)
    for m,r in results.items():
        print(m,{k:v for k,v in r.items() if k!='rows'})
        print('deficit',next((c for c in r['rows'] if c['last'] is None),None))
        print('local conflict',next((c for c in r['rows'] if c['within']>c['allowed']),None))
