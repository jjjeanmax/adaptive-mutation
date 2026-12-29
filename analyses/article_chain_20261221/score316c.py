"""Replay both decision points without labels before scoring any transition."""
from pathlib import Path
from collections import defaultdict, Counter
from bisect import bisect_right
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live316c as live
from live316c import ResponseLane, check, fit, b, WAIT, DUE, UNKNOWN, NS
from score316 import quantile

def replay(r,model,known):
    events=[]
    diagnostics=Counter()
    for role,group in enumerate(('background','episodes')):
        log=iter((t,s) for t,l,s in r['checks'] if l==role)
        keep=ResponseLane(model)
        prev=r['origin']
        for j in r[group]:
            check(prev<j['start']<=j['leaving']<=j['resume']<=j['registered'] and j['retired']==UNKNOWN)
            prev=j['start']
            fresh=ResponseLane(model)
            for i,c in enumerate(j['calls']):
                t,s,v=c['enter'],c['status'],c['verb']
                start=c.get('admit',t)
                accepted,status=next(log)
                check(prev<start<=t<=c['ready']<c['send']<=accepted<=c['receipt']<=j['leaving'])
                check(status==s)
                pair=[list(x.enter(t,v)) for x in (keep,fresh)]
                if not known:
                    check(pair==c['answer'])
                events.append((start,'entry',role,start if known else c['ready'],pair,c['receipt']))
                prev=c['receipt']
                tickets=[x.returned(prev,t,s) for x in (keep,fresh)]
                calls=j['calls']
                end=j['leaving']
                if i+1<len(calls):
                    nx=calls[i+1]
                    end=nx.get('admit',nx['enter'])
                at=prev+WAIT
                if at<min(end,r['stop']):
                    diagnostics['timer_windows']+=1
                if known:
                    if at>=end:
                        continue
                    posted=at
                elif 'alarm' in c:
                    check('skipped' not in c)
                    at,posted=c['alarm'],c['posted']
                    check(prev+WAIT<=at<=posted and at<prev+DUE)
                else:
                    if 'skipped' in c:
                        check(c['skipped']>=prev+DUE)
                    check('posted' not in c and 'post' not in c)
                    continue
                pair=[list(x.alarm(at,u)) for x,u in zip((keep,fresh),tickets,strict=True)]
                if not known:
                    check(pair==c['post'])
                if posted>=min(end,prev+DUE):
                    diagnostics['obsolete']+=1
                    continue
                events.append((at,'post',role,posted,pair,prev))
            fresh.cancel()
            prev=j['registered']
        check(next(log,None) is None)
    return sorted(events),diagnostics


class Score:
    def __init__(self):
        self.tables=defaultdict(Counter)
        self.diag=Counter()
        self.delay=defaultdict(list)

    def assess(self,key,q,ev,limit):
        timely=bool(ev and ev[3]<limit)
        for k,arm in enumerate(('keep','fresh')):
            pred=ev[4][k][0] if timely else UNKNOWN
            m=self.tables[arm+'/'+key]
            m['n']+=1
            if ev is None:
                m['absent']+=1
            elif not timely:
                m['start_late' if ev[0]>=limit else 'registered_late']+=1
            else:
                m[ev[1]]+=1
            m['ok' if q==pred else 'unknown' if pred==UNKNOWN else 'wrong']+=1
            m['gave_'+str(pred)]+=1

    def add(self,r,events,diag):
        self.diag.update(diag)
        self.diag['recordings']+=1
        stop=r['stop']
        check(stop-r['origin']==(10*NS if r['block']%2 else 4250000000))
        data=[(t,q) for t,q in r['ref'] if t<stop]
        check(data[0][1]==0 and all(t<u and q!=p for (t,q),(u,p) in zip(data,data[1:])))
        stamps=[t for t,q in data]
        ends=stamps[1:]+[stop]
        per=defaultdict(list)
        for ev in events:
            at,kind,role,ready,pair,receipt=ev
            if at>=stop:
                self.diag['censored_'+kind]+=1
                continue
            self.delay[kind].append(ready-at)
            if kind=='post':
                self.delay['since_return'].append(ready-receipt)
            i=bisect_right(stamps,at)-1
            check(i>=0)
            q=data[i][1] if role else 0
            limit=min(at+DUE,ends[i] if role else stop)
            self.assess(kind+'/'+str(q),q,ev,limit)
            if not q:
                self.assess(kind+('/between' if role else '/background'),q,ev,limit)
            if role and at>stamps[i]:
                per[i].append(ev)
        for i,(t,q) in enumerate(data):
            if not i:
                continue
            limit=min(t+DUE,ends[i])
            if ends[i]<t+DUE:
                self.diag['short_'+str(q)]+=1
            for name in ('entry_only','either'):
                seq=[ev for ev in per[i] if name=='either' or ev[1]=='entry']
                self.assess(name+'/'+str(q),q,seq[0] if seq else None,limit)
                if q:
                    for k,arm in enumerate(('keep','fresh')):
                        m=self.tables[arm+'/'+name+'/premature']
                        m['n']+=1
                        m['early']+=int(any(e[4][k][0]==0 and e[3]<min(e[0]+DUE,ends[i]) for e in seq))

    def export(self):
        return dict(counts=self.tables,diagnostics=self.diag,ns={k:quantile(a) for k,a in self.delay.items()})


def run(known):
    source=b if known else live
    doc=json.loads(source.DEST.read_bytes())
    check(doc['pins']==source.pins())
    model=fit.load()
    rows=doc['rows']
    checks=[]
    for r,key in zip(rows,source.schedule(),strict=True):
        check((r['block'],r['level'],r['seed'])==key)
        checks.append(replay(r,model,known))
    groups={v:Score() for v in ('all','normal','slow')}
    for r,obs in zip(rows,checks,strict=True):
        for g in ('all','slow' if r['block']%2 else 'normal'):
            groups[g].add(r,*obs)
    result={k:v.export() for k,v in groups.items()}
    result.update(source=fit.sha(source.DEST),known=known)
    path=HERE/('known316c.json' if known else 'scores316c.json')
    if path.exists():
        check(json.loads(path.read_bytes())==result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')
    print(result['all']['diagnostics'])
    for k in ('entry_only','either'):
        print(k,[tuple(result['all']['counts']['fresh/'+k+'/'+str(q)][a] for a in ('ok','wrong','n')) for q in range(6)])


if __name__=='__main__':
    check(sys.argv[1:] in (['--known'],['--live']))
    run(sys.argv[1]=='--known')
