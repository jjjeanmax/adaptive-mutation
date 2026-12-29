"""Verify the frozen forecasts independently of the paired delivery outcomes."""
import base64
from collections import Counter,defaultdict
import hashlib
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live317 as run
from live317 import check,use,prior

PIN='38e4dcea27b0f23da1ed57e8d4a3683ee8509b50471f7e2051a92f4fc50ed964'


def expected(k):
    return (sum((n+7+k)*(22+(n*13)%33) for n in range(40)),
            sum(max(23+(n*7)%29-n-k,0) for n in range(40)))


def proof(data):
    check(data['seed']==run.SEED and data['blocks']==12 and data['pins']==run.pins())
    weights=prior.models()
    source=iter(data['source'])
    receiver=iter(data['received'])
    peers={}
    links={}
    prev=0
    for spec,r in zip(run.schedule(),data['rows'],strict=True):
        gen,b,ids,role,calc,change,obs,mode=spec
        check(r['row']==json.loads(json.dumps(spec)))
        t=r['t']
        peer=use.Viewed(*r['peer'])
        final=use.Viewed(*r['final'])
        cut,issued,point=r['cut'],r['registered'],r['point']
        sent,seen,val=r['apply']
        check(prev<t<r['prior'][0]<r['prior'][1]<=peer.received<=sent<seen<=cut<=issued)
        check(issued<=r['get'][0]<r['get'][1]<=final.received<=point<=r['stop'])
        prev=r['stop']
        for view in (peer,final):
            check(view[:3]==(gen,41,7))
            check(peers.setdefault(view.channel,view.value)==view.value)
            check(links.setdefault(view.value,view.channel)==view.channel)
        for part,tag in enumerate(('prior','get')):
            code,at,checksum=next(source)
            check(code==part and r[tag][0]<at<r[tag][1] and
                  checksum==zlib.crc32(run.DOCUMENTS[part]))
        check(val==expected(0)[calc] and peer.value==ids[role])
        # Verify the inputs and replay forecasts using no outcome of the second GET.
        job=use.Job(gen,41,7,t,ids[0],ids[:2],expected(0),not change and b%2==0)
        views=run.views(peer,peer._replace(received=seen,value=val),obs)
        ans=use.issue(job,peer.channel,*views,cut)
        engine=prior.Estimate(weights)
        engine.call(t,0,True)
        engine.returned(r['prior'][1],t,200)
        code=prior.OUT.unpack(engine.call(cut,0,True))[run.BASE]
        mask=use.widen(code,ans.view[4])
        check(r['decision']==[list(ans.view),code,mask])
        check(mask & (63 if code==6 else 1<<code))
        # Verify the post-forecast physical route and release policy separately.
        check(final.value==ids[(role+1+b%2)%3 if change==2 else role])
        check(use.release(mode,ans,job,final.channel,final,point)==r['allow'])
        check(r['allow']==(r['consumed'] is not None))
        real=None
        for part,app,view in ((0,r['apply'],peer),(1,r['consumed'],final)):
            if app is None:
                continue
            start,end,amount=app
            generation,p,who,got,calculated,crc,x=next(receiver)
            check(generation==gen and p==part and view.value==who)
            check(start<got<=calculated<end and amount==x)
            check(crc==zlib.crc32(run.DOCUMENTS[part]))
            check(x==expected(4*part)[calc ^ int(part==1 and change==1)])
            if part:
                check(point<=start and end<=r['stop'])
                real=(who,x)
        timing=(issued-t,issued-cut,r['get'][0]-issued)
        yield spec,ans.view,code,mask,real,timing,job.fixed
    check(next(source,None) is None and next(receiver,None) is None and len(peers)==36)


def quantile(rows):
    x=sorted(rows)
    return [x[0],*[x[(len(x)*p-1)//100]for p in (50,95,100)]]


def summarize(verified):
    groups=defaultdict(dict)
    for spec,*values in verified:
        gen,b,ids,role,calc,change,obs,mode=spec
        key=b,ids,role,calc,change,obs
        check(mode not in groups[key])
        groups[key][mode]=values
    check(len(groups)==864)
    stages=defaultdict(Counter)
    predictions=defaultdict(Counter)
    policies=defaultdict(Counter)
    delays=defaultdict(list)
    pair=defaultdict(list)
    for key,arms in groups.items():
        b,ids,role,calc,change,obs=key
        check(set(arms)==set(use.MODES))
        first=arms['observe']
        realized=first[3]
        check(realized is not None)
        routable=realized[0] in ids[:2]
        correct_amount=realized[1]==expected(4)[0]
        truth=int(routable and correct_amount)
        cls='ok' if truth else 'deviation'
        kind=('stable','other_use','reroute')[change]
        keys=['all',obs,obs+'/'+kind,obs+('/fixed' if first[-1] else '/flexible'),
              obs+'/'+('primary','delegate','unlisted')[role]]
        view=first[0]
        timely=first[4][0]<use.DUE and first[4][2]>0
        for name,value in zip(use.NAMES,view,strict=True):
            for tag in keys:
                z=predictions[tag+'/'+name+'/'+cls]
                z['n']+=1
                z['ok' if timely and value==truth else 'error'
                  if timely and value!=-1 else 'unknown']+=1
            pair[obs,kind,b,role,name].append((truth,timely and value==truth))
        for mode,(decision,code,mask,actual,timing,fixed) in arms.items():
            check(fixed==first[-1] and (actual is None or actual==realized))
            for tag in keys:
                z=policies[tag+'/'+mode]
                z['n']+=1
                z['good' if truth else 'bad']+=1
                if actual is None:
                    z['blocked_good' if truth else 'blocked_bad']+=1
                else:
                    z['served_good' if truth else 'served_bad']+=1
                for m,name in ((63 if code==6 else 1<<code,'base'),(mask,'wide')):
                    if mode=='observe':
                        stats=stages[tag+'/'+name]
                        stats['n']+=1
                        stats['correct' if m==1 else 'excluded' if m&1==0 else 'unknown']+=1
                        stats['timely_correct']+=int(m==1 and timely)
            delays['total'].append(timing[0])
            delays['decision'].append(timing[1])
            delays['lead'].append(timing[2])
    paired=defaultdict(Counter)
    for (obs,kind,b,role,name),sides in pair.items():
        check(len(sides)==2)
        for tag in (obs,obs+'/'+kind):
            z=paired[tag+'/'+name]
            z['pairs']+=1
            if sides[0][0]!=sides[1][0]:
                z['opposite']+=1
                z['both']+=int(all(v[1] for v in sides))
    timing={k:quantile(v) for k,v in delays.items()}
    return dict(source=PIN,phase=stages,forecasts=predictions,policies=policies,
                pairs=paired,ns=timing,timely=sum(d<use.DUE and l>0 for d,l in
                zip(delays['total'],delays['lead'],strict=True)))


def run_score():
    raw=zlib.decompress(base64.b64decode(run.ARCHIVE.read_bytes().strip(),validate=True))
    check(hashlib.sha256(raw).hexdigest()==PIN)
    data=json.loads(raw)
    report=summarize(proof(data))
    path=HERE/'scores317.json'
    if path.exists():
        check(json.loads(path.read_bytes())==report)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=2)
            f.write('\n')
    print(report['ns'],report['timely'])
    print({k:v for k,v in report['policies'].items() if k.startswith('all/')})


if __name__=='__main__':
    run_score()
