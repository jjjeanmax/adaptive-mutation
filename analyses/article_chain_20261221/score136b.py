"""Only after locking responses. Common deadlines, no timer-only detections."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from pathlib import Path
import sys
import measure136b as b
from measure136b import m, MS, NAMES, check, save, UNKNOWN, DUE, STOP
from score135 import truth, matches, clock, UNIT, PAIR_TYPES
from score136 import result, enough


class View:
    def __init__(self,results):
        self.rows=results
        self.key=[r[0]*UNIT for r in results]
        check(all(x<y for x,y in zip(self.key,self.key[1:])))

    def at(self,t):
        i=bisect_left(self.key,t)-1
        if i<0:
            return (UNKNOWN,)*len(NAMES)
        return tuple(v if t<u*UNIT else UNKNOWN
                     for v,u in zip(*self.rows[i][-2:],strict=True))

    def first(self,start,end):
        times=[None]*len(NAMES)
        for i in range(bisect_right(self.key,start),len(self.key)):
            free,t,src,codes,until=self.rows[i]
            if free*UNIT>=end or free*UNIT-start>=DUE*UNIT:
                break
            if t*UNIT<=start or src==2:
                continue
            for k,code in enumerate(codes):
                if code==1 and times[k] is None and free<until[k]:
                    times[k]=free*UNIT-start
        return times


def alarms(rows):
    marked=set()
    for free,_,_,values,ends in rows:
        if free>=STOP:
            continue
        for name,value,expires in zip(NAMES,values,ends,strict=True):
            if value not in (0,UNKNOWN) and free<expires:
                marked.add(name)
    return {**{k:1 for k in marked},**{'additional_'+k:1 for k in marked if 'base' not in marked}}


def observations(row):
    labels,_,intervals=truth(row)
    stamps=[clock(t['time_s']) for t in row['truth']]
    phases=[t['state'] for t in row['truth']]
    changes=[(ts,stamps[i+1] if i+1<len(stamps) else STOP*UNIT)
             for i,ts in enumerate(stamps) if i and phases[i-1:i+1]==[0,1]]
    def obs(key,t):
        i=bisect_right(stamps,t)-1
        check(i>=0)
        return key,t,phases[i],i>0 and phases[i-1:i+1]==[0,1] and t-stamps[i]<50*MS*UNIT
    http=[obs(i,clock(row['events'][i]['received_s'])) for i in labels]
    grid=[obs(None,t*UNIT) for t in range(225*MS,STOP,50*MS)]
    check(all(q==labels[i][1] for i,t,q,v in http))
    return dict(http=http,grid=grid),matches(row,labels,intervals),changes


class Table:
    def __init__(self):
        self.groups=defaultdict(Counter)
        self.totals=defaultdict(Counter)
        self.pairs=defaultdict(Counter)
        self.delay=defaultdict(Counter)
        self.alarm=Counter()
        self.runs=[]
        self.changes=0

    def add(self,r,observed,out):
        views,pairs,transitions=observed
        self.changes+=len(transitions)
        view=View(out)
        profile=r.get('profile','all')
        scores=defaultdict(Counter)
        hits={}
        for start,end in transitions:
            for k,t in zip(NAMES,view.first(start,end),strict=True):
                if t is not None:
                    self.delay[k]['timely']+=1
                    self.delay[k]['early']+=int(t<50*MS*UNIT)
        for axis,entries in views.items():
            for i,t,q,onset in entries:
                values=view.at(t)
                if i is not None:
                    hits[i]=tuple(x==q for x in values)
                for k,v in zip(NAMES,values,strict=True):
                    key=axis+'/'+k
                    z=result(v,q)
                    scores[key][z]+=1
                    self.groups[key+'/'+profile+'/'+str(q)][z]+=1
                    if onset:
                        scores[key+'/onset'][z]+=1
        for group,indices in pairs.items():
            for i,j in indices:
                for k,a,both in zip(NAMES,hits[i],hits[j],strict=True):
                    self.pairs[k+'/'+group]['ok' if a and both else 'other']+=1
        if r['scenario']==0:
            check(all(t['state']==0 for t in r['truth']))
            self.alarm['n']+=1
            self.alarm.update(alarms(out))
        for key,d in scores.items():
            self.totals[key].update(d)
        self.runs.append(dict(profile=profile,counts=scores))

    def summary(self,part):
        big=part=='r06'
        n=216 if big else 36
        check(len(self.runs)==n and self.changes==(835 if big else 139) and self.alarm['n']==n//6)
        num=18 if big else 6
        passed={}
        gains=[]
        for axis,total in [('http',170636 if big else 24669),('grid',476*n)]:
            for k in NAMES:
                key=axis+'/'+k
                cells=[v for j,v in self.groups.items() if j.startswith(key+'/')]
                check(len(cells)==num and sum(cells,Counter())==self.totals[key] and
                      self.totals[key].total()==total)
                passed[key]=sum(map(enough,cells))
            gains.append(self.totals[axis+'/joint/onset']['wrong']<self.totals[axis+'/base/onset']['wrong'])
            for key,cell in self.groups.items():
                if key.startswith(axis+'/base/') and key.endswith('/0'):
                    gains.append(self.groups[key.replace('/base/','/joint/')]['ok']>=cell['ok'])
        for pair,size in zip(PAIR_TYPES,[26,7,25,8],strict=True):
            a,c=self.pairs['base/'+pair],self.pairs['joint/'+pair]
            check(a.total()==c.total() and (not big or a.total()==size))
            gains.append(c['ok']>=a['ok'])
        return dict(n=n,transitions=self.changes,groups=self.groups,totals=self.totals,
                    delay=self.delay,alarms=self.alarm,runs=self.runs,pairs=self.pairs,passed=passed,
                    accepted=all(gains) and not self.alarm['additional_joint']
                    and passed['http/joint']==passed['grid/joint']==num)


def control(rows,mode,case,fault):
    counts=Counter()
    for profile in ('nominal','higher_legit','slower_agent'):
        subset=[(i,r) for i,r in enumerate(rows) if r['profile']==profile and r['scenario']==0]
        check(len(subset)==12)
        for (i,r),(_,other) in zip(subset,subset[1:]+subset[:1],strict=True):
            left,a=m.line_times(r)
            right,d=m.line_times(other)
            check(not a and not d and all(t['state']==0 for x in (r,other) for t in x['truth']))
            lanes=[left,[(t+400*MS,v) for t,v in right if t+400*MS<STOP]]
            if fault=='common':
                del lanes[1][2]
            frames=[m.old.Snapshot(t,t+1,0,0,0) for t in range(0,STOP,50*MS)]
            events,_=b.records(lanes,frames,mode,case,i,[1]*959,None if fault=='common' else fault)
            _,costs,_=b.replay(events)
            _,_,out=b.replay(events,[1]*len(costs))
            counts['n']+=1
            counts.update(alarms(out))
    return counts


def run(folder,part,mode,flags):
    stem=b.name(part,mode)
    seal,tape=m.old.sealed(stem+'_trace','pins136b')
    pin,series=b.sources(folder,part,mode)
    check(tape['meta']==b.meta(part,mode,pin))
    rows=b.partition(folder,part)
    tables=[Table() for _ in b.CASES]
    for i,(r,snaps,entries) in enumerate(zip(rows,series,tape['runs'],strict=True)):
        lines=m.line_times(r)
        obs=observations(r)
        for case,saved,table in zip(b.CASES,entries,tables,strict=True):
            a,c=m.old.m.unpack(saved[1])
            events,_=b.records(lines,snaps,mode,case,i,a)
            sig,_,out=b.replay(events,c)
            check(sig==saved[0] and b.replay(events,c,True)[0]==sig)
            table.add(r,obs,out)
    doc=dict(tape=seal,mode=mode,part=part,cases={})
    for case,table in zip(b.CASES,tables,strict=True):
        name=case[0]+str(case[1])
        out=table.summary(part)
        if part=='r06':
            out['routine_pair']=control(rows,mode,case,None)
            out['accepted'] &= not out['routine_pair']['joint']
            if case==('clear',1):
                doc['faults']={k:control(rows,mode,case,k) for k in ('transport','source','common')}
                out['accepted'] &= not any(v['joint'] for v in doc['faults'].values())
        doc['cases'][name]=out
        print(stem,name,out['passed']['http/joint'],out['passed']['grid/joint'],
              out.get('routine_pair'),out['accepted'],flush=True)
    save(stem+'_result',doc,flags)


if __name__=='__main__':
    folder,mode,*flags=sys.argv[1:]
    check(flags in ([],['--write']) and mode in m.old.STREAM)
    for part in ('test','r06'):
        run(Path(folder),part,mode,flags)
