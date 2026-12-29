"""Independent arithmetic, source, application and causal-order checks for 317C."""
from collections import Counter,defaultdict
import hashlib
import json
import sys
from pathlib import Path
import zlib
import base64

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live317c as a
from live317c import use,selected,check
from score317 import expected,quantile

PIN='d18350f240fd7ccb208fa05c624cafe9763354f65c79fc67ca32aed7a130dde8'
SIG=((6,18),(6,1))


def unpack_data(doc):
    check(doc['pins']==a.pins() and doc['blocks']==12 and doc['seed']==a.SEED)
    prev=0
    source=iter(doc['source'])
    consumers=iter(doc['received'])
    peers={}
    channels={}
    serials=Counter()
    for spec,r in zip(a.schedule(),doc['rows'],strict=True):
        check(r['row']==json.loads(json.dumps(spec)))
        g,b,ids,role,prior,switch,case,op,mode=spec
        start,cut,reg,now=r['start'],r['cut'],r['issued'],r['now']
        pre,peer,last=[use.Viewed(*r[n])for n in ('before','peer','verify')]
        check(prev<start<=r['prior'][0]<r['prior'][1]<=pre.received)
        check(pre.received<=r['previous'][0]<r['previous'][1]<=peer.received)
        check(peer.received<=r['ready'][0]<r['ready'][1]<=r['probe'][0][0])
        check(r['probe'][0][1]<=r['probe'][1][0]<r['probe'][1][1]<=cut<=reg)
        check(reg<=r['get'][0]<r['get'][1]<=last.received<=now<=r['result'][0])
        check(r['result'][1]<=r['stop'])
        prev=r['stop']
        check(pre.value==ids[role] and peer.value==ids[(role+switch*(1+b%2))%3])
        check(last.value==peer.value and last.channel==peer.channel)
        for v in (pre,peer,last):
            check(v[:3]==(g,41,7) and peers.setdefault(v.channel,v.value)==v.value
                  and channels.setdefault(v.value,v.channel)==v.channel)
        for i,k in enumerate(('prior','get')):
            part,stamp,crc=next(source)
            check(i==part and r[k][0]<stamp<r[k][1] and crc==zlib.crc32(a.DOCUMENTS[i]))

        def received(action,times,recipient,data):
            gen,who,what,t,u,serial,crc,value=next(consumers)
            check(gen==g and who==recipient and what==action and times[0]<t<=u<times[1])
            check(serial==serials[who]==times[2] and value==times[3] and crc==zlib.crc32(data))
            return who,value

        first=received(a.OLD,r['previous'],pre.value,a.DOCUMENTS[0])
        check(first[1]==expected(0)[prior])
        config={'open':b'U','misstated':b'M'}.get(case,b'C')
        serials[peer.value]+=1
        ready=received(a.START,r['ready'],peer.value,config)
        check(ready[1]==int(case!='open'))
        job=use.Job(g,41,7,start,ids[0],ids[:2],expected(0),False)
        slot=selected.Reservation(job,peer.channel,r['ready'][2],peer.value,r['ready'][1],bool(ready[1]))
        trials=[]
        for i,p in enumerate(r['probe']):
            _,answer=received(a.SAMPLE,p,peer.value,a.EXAMPLES[i])
            check(answer==SIG[op%2][i])
            if not (case=='one' and i):
                trials.append(selected.Trial(slot,i,p[1],answer))
        base=use.issue(job,pre.channel,pre,pre._replace(value=first[1],received=r['previous'][1]),cut)
        new=selected.assess(job,slot,tuple(trials),SIG,cut)
        verdict=[base.view[4],new.equivalent,new.restricted]
        check(verdict==r['verdict'])
        # Only after checking the forecast look at reassignments and actual use.
        check((case=='cancel')==(r['change'] is not None))
        if case=='cancel':
            check(r['get'][1]<=r['change'][0]<r['change'][1]<=last.received)
            serials[peer.value]+=1
            received(a.REPLACE,r['change'],peer.value,b'R')
        serial=serials[peer.value]
        if mode in ('observe','joint_final'):
            allow=use.release(mode,base,job,last.channel,last,now)
        else:
            allow=selected.permit(new,job,last.channel,last,serial,now,restrict=mode=='bounded')
        check(allow==r['go'])
        actual=None
        if allow:
            actual=received(a.END,r['result'],peer.value,a.DOCUMENTS[1])
            check(actual[1]==expected(4)[int(op in (1,2)) ^ int(case=='cancel')])
        else:
            check(received(a.DROP,r['result'],peer.value,b'-')[1]==0)
        yield spec,verdict,actual,(reg-start,reg-peer.received,r['get'][0]-reg,now-start,r['result'][1]-start)
    check(next(source,None) is None and next(consumers,None) is None and len(peers)==36)


def score(rows):
    groups=defaultdict(dict)
    for spec,verdict,actual,timing in rows:
        key=spec[1:-1]
        mode=spec[-1]
        check(mode not in groups[key])
        groups[key][mode]=verdict,actual,timing
    check(len(groups)==2016)
    forecasts=defaultdict(Counter)
    outcomes=defaultdict(Counter)
    intervals=defaultdict(list)
    for (b,ids,role,prior,switch,case,op),arms in groups.items():
        check(set(arms)==set(a.MODES))
        base,out,t=arms['observe']
        valid=out[0] in ids[:2] and out[1]==expected(4)[0]
        for tag in (case,'all',case+('/same' if not switch else '/switched')):
            for name,p in zip(a.MODES[1:],base,strict=True):
                x=forecasts[tag+'/'+name+('/good' if valid else '/bad')]
                x['n']+=1
                x['unknown' if p==-1 or t[0]>=use.DUE or t[2]<=0
                  else 'correct' if p==valid else 'error']+=1
            for mode,(pred,value,lags) in arms.items():
                check(value is None or value==out)
                y=outcomes[tag+'/'+mode]
                y['n']+=1
                y['good' if valid else 'bad']+=1
                y['issue_ontime']+=int(lags[0]<use.DUE and lags[2]>0)
                y['use_ontime']+=int(lags[3]<use.DUE)
                y['finish_ontime']+=int(lags[4]<use.DUE)
                y[('blocked_' if value is None else 'served_')+('good' if valid else 'bad')]+=1
                if tag=='all':
                    for key,v in zip(('register','probe','lead','use','finish'),lags,strict=True):
                        intervals[key].append(v)
    return dict(pins=PIN,forecast=forecasts,policy=outcomes,
                ns={k:quantile(v) for k,v in intervals.items()})


if __name__=='__main__':
    raw=zlib.decompress(base64.b64decode(a.ARCHIVE.read_bytes().strip(),validate=True))
    check(hashlib.sha256(raw).hexdigest()==PIN)
    report=score(unpack_data(json.loads(raw)))
    path=HERE/'scores317c.json'
    if path.exists():
        check(json.loads(path.read_bytes())==report)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=2)
            f.write('\n')
    print(report['ns'])
    for case in (*a.TYPES,'all'):
        print(case,[(v['bad'],v['blocked_bad'],v['good'],v['blocked_good'])
                    for method in a.MODES[1:] for v in [report['policy'][case+'/'+method]]])
