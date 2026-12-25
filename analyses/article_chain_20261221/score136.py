"""Join the recorded return monitor to delayed reference data at two clocks."""
from bisect import bisect_left,bisect_right
from collections import defaultdict, Counter
from pathlib import Path
import sys
import measure136 as m
from measure136 import MS, NAMES, check, save, UNKNOWN, DUE, STOP
from score135 import truth, matches, clock, UNIT, PAIR_TYPES


def limit(row,k):
    free,t,src,expires,point,values = row
    return point if values[k]==1 and values[0]!=1 else expires


def valid(row,k,t):
    return row[-1][k] if t<limit(row,k)*UNIT else UNKNOWN


class View:
    def __init__(self,results):
        self.rows = results
        self.key = [r[0]*UNIT for r in results]
        check(all(x<y for x,y in zip(self.key,self.key[1:])))

    def at(self,t):
        i = bisect_left(self.key,t)-1
        if i<0:
            return (UNKNOWN,)*len(NAMES)
        return tuple(valid(self.rows[i],k,t) for k in range(len(NAMES)))

    def first(self,start,end):
        # A timer alone is not evidence that arrived after a change.
        times = [None]*len(NAMES)
        for i in range(bisect_right(self.key,start),len(self.key)):
            free,t,src,*_ = row = self.rows[i]
            if free*UNIT>=end or free*UNIT-start>=DUE*UNIT:
                break
            if t*UNIT<=start or src==2:
                continue
            for k,code in enumerate(row[-1]):
                if code==1 and times[k] is None and free<limit(row,k):
                    times[k]=free*UNIT-start
        return times


def result(x,y):
    return 'unknown' if x==UNKNOWN else 'ok' if x==y else 'wrong'


def enough(c):
    n=sum(c.values())
    return n>0 and 5*c['ok']>=4*n and 20*c['wrong']<=n


class Counts:
    def __init__(self):
        self.group = defaultdict(Counter)
        self.totals = defaultdict(Counter)
        self.pairs = defaultdict(Counter)
        self.delays = defaultdict(list)
        self.runs = []
        self.alarms = Counter()
        self.transitions = 0

    def add(self,r,labels,pairs,view):
        stamps=[clock(t['time_s']) for t in r['truth']]
        phases=[t['state'] for t in r['truth']]
        check(stamps==sorted(set(stamps)) and phases[0]==0)
        profile = r['profile']
        tally = defaultdict(Counter)
        seen = {}
        for j in range(1,len(stamps)):
            if (phases[j-1],phases[j])!=(0,1):
                continue
            self.transitions += 1
            right = stamps[j+1] if j+1<len(stamps) else STOP*UNIT
            for name,d in zip(NAMES,view.first(stamps[j],right),strict=True):
                if d is not None:
                    self.delays[name].append(d)

        def score(t,grid):
            j = bisect_right(stamps,t)-1
            check(j>=0)
            q = phases[j]
            onset = j>0 and q==1 and phases[j-1]==0 and t-stamps[j]<50*MS*UNIT
            values = view.at(t)
            for name,v in zip(NAMES,values,strict=True):
                key = grid+'/'+name
                z = result(v,q)
                tally[key][z] += 1
                self.group[key+'/'+profile+'/'+str(q)][z] += 1
                if onset:
                    tally[key+'/onset'][z] += 1
            return q,values

        for i,(_,q) in labels.items():
            stamp=clock(r['events'][i]['received_s'])
            y,seen[i]=score(stamp,'http')
            check(y==q)
        for t in range(225*MS,STOP,50*MS):
            score(t*UNIT,'grid')
        for pair,indices in pairs.items():
            for a,b in indices:
                for k,name in enumerate(NAMES):
                    ok = seen[a][k]==labels[a][1] and seen[b][k]==labels[b][1]
                    self.pairs[name+'/'+pair]['ok' if ok else 'other'] += 1
        if set(phases)=={0}:
            self.alarms['n']+=1
            self.alarms.update(alarms(view.rows))
        for key,c in tally.items():
            self.totals[key].update(c)
        self.runs.append(dict(profile=profile,counts=tally))

    def summary(self):
        check(self.transitions==835 and self.alarms['n']==36 and len(self.runs)==216)
        passed={}
        gains=[]
        for grid,n in [('http',170636),('grid',102816)]:
            for name in NAMES:
                k=grid+'/'+name
                rows=[c for key,c in self.group.items() if key.startswith(k+'/')]
                check(len(rows)==18 and sum(rows,Counter())==self.totals[k] and self.totals[k].total()==n)
                passed[k]=sum(enough(c) for c in rows)
            gains.append(self.totals[grid+'/confirm/onset']['wrong']<self.totals[grid+'/base/onset']['wrong'])
            for profile in ('nominal','higher_legit','slower_agent'):
                suffix='/'+profile+'/0'
                gains.append(self.group[grid+'/confirm'+suffix]['ok']>=self.group[grid+'/base'+suffix]['ok'])
        for pair,n in zip(PAIR_TYPES,[26,7,25,8],strict=True):
            for name in NAMES:
                check(self.pairs[name+'/'+pair].total()==n)
            gains.append(self.pairs['confirm/'+pair]['ok']>=self.pairs['base/'+pair]['ok'])
        delays={}
        for name,xs in self.delays.items():
            a=sorted(xs)
            delays[name]=dict(n=len(a),early50=sum(v<50*MS*UNIT for v in a),
                              middle=[a[(len(a)-1)//2],a[len(a)//2]],p95=a[(95*len(a)-1)//100])
        check(self.totals['http/base/onset'].total()==1826)
        return dict(runs=self.runs,classes=self.group,totals=self.totals,passed=passed,
                    pairs=self.pairs,alarms=self.alarms,transitions=self.transitions,
                    elapsed_1e21_seconds=delays,
                    accepted=all(gains) and not self.alarms['additional_confirm']
                    and all(passed[g+'/confirm']==18 for g in ('http','grid')))


def alarms(outputs):
    # All positive-duration indications, not just those sampled at fixed times.
    raised=set()
    for row in outputs:
        free=row[0]
        if free>=STOP:
            continue
        for k,name in enumerate(NAMES):
            if row[-1][k] not in (0,UNKNOWN) and free<limit(row,k):
                raised.add(name)
    return {**{k:1 for k in raised},**{'additional_'+k:1 for k in raised if 'base' not in raised}}


def controls(rows,mode,case):
    totals=Counter()
    for profile in ('nominal','higher_legit','slower_agent'):
        subset=[(i,r) for i,r in enumerate(rows) if r['profile']==profile and r['scenario']==0]
        check(len(subset)==12)
        for (i,r),(_,other) in zip(subset,subset[1:]+subset[:1],strict=True):
            left,a=m.line_times(r)
            right,b=m.line_times(other)
            check(not a and not b and set(t['state'] for x in (r,other) for t in x['truth'])=={0})
            lines=[left,[(t+400*MS,v) for t,v in right if t+400*MS<STOP]]
            frames=[m.old.Snapshot(t,t+1,0,0,0) for t in range(0,STOP,50*MS)]
            events=m.notifications(lines,frames,mode,case,i)
            # Known q0 is a logical specificity control, not a second timing trial.
            sig,costs,_=m.replay(events)
            swapped,_,outputs=m.replay(events,[1]*len(costs),True)
            check(swapped==sig)
            totals['n']+=1
            totals.update(alarms(outputs))
    return totals


def run(folder,mode,flags):
    pin,series=m.old.sources(folder,mode)
    stem=m.name(mode)
    tape,data=m.old.sealed(stem+'_trace','pins136')
    check(data['meta']==m.meta(mode,pin))
    rows=m.partition(folder,'r06')
    tables=[Counts() for _ in m.CASES]
    for i,(r,snaps,entries) in enumerate(zip(rows,series,data['runs'],strict=True)):
        labels,_,intervals=truth(r)
        pairs=matches(r,labels,intervals)
        lines=m.line_times(r)
        for case,entry,tally in zip(m.CASES,entries,tables,strict=True):
            events=m.notifications(lines,snaps,mode,case,i)
            costs=m.old.m.unpack(entry[1])
            sig,_,answers=m.replay(events,costs)
            check(sig==entry[0])
            check(m.replay(events,costs,True)[0]==sig)
            tally.add(r,labels,pairs,View(answers))
    doc=dict(tape=tape,mode=mode,cases={})
    for case,tally in zip(m.CASES,tables,strict=True):
        name=case[0]+str(case[1])
        out=tally.summary()
        out['routine_pair']=controls(rows,mode,case)
        out['accepted'] &= not out['routine_pair']['confirm']
        doc['cases'][name]=out
        print(mode,name,out['passed'],out['routine_pair'],out['accepted'],flush=True)
    save(stem+'_result',doc,flags)


if __name__ == '__main__':
    folder,*flags=sys.argv[1:]
    check(flags in ([],['--write']))
    for mode in m.old.STREAM:
        run(Path(folder),mode,flags)
