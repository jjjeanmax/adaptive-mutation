"""Independently join the read-only destination snapshots to predictions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import sink347 as t
from sink347 import check,H

OUT=HERE/'effects347.json'


def sealed(path):
    raw=path.read_bytes()
    check(H(raw)==json.loads((HERE/'seal347p.json').read_bytes())['files'][path.name])
    payload=json.loads(zlib.decompress(raw))
    check(t.pins()==payload['pins'])
    return payload['rows']


def summary(a):
    s=sorted(a)
    return dict(n=len(s),median=s[len(s)//2],p95=s[(95*len(s)-1)//100],maximum=max(s))


def records(before):
    a={(k,ver,pos):x for k,ver,pos,x in before}
    check(len(a)==len(before))
    return a


def judge():
    logs=sealed(t.PRE)
    pre={(i,m):(set(allow),{k:r for k,*r in a}) for i,m,allow,a in logs}
    outcomes=sealed(t.POST)
    post={(i,m):(op,b) for i,m,op,b in outcomes}
    plan=t.design()
    check(len(post)==len(pre)==len(outcomes)==len(logs)==len(plan)*3)
    timing=defaultdict(list)
    counts=defaultdict(Counter)
    labels=defaultdict(Counter)
    patterns=defaultdict(Counter)
    for i,(item,group,field,cause,doc) in enumerate(plan):
        for mode in ('control','full','filter'):
            opening,(v,old,before,after,raw) = post[i,mode]
            check([x for j,x in raw]==doc and [j for j,x in raw]==list(range(1,5)))
            check(v==10+item+int(group=='changed'))
            check((old==before)==(group=='paired'))
            init,final=records(before),records(after)
            check(len(init)==8 and init.items()<=final.items())
            allow,evidence=pre[i,mode]
            check(allow==(set(range(5)) if cause in ('audit','permitted') else {0}))
            if mode!='control':
                check(post[i,'control'][:1]==(opening,))
                check(post[i,'control'][1][:3]==[v,old,before])
            if mode=='full':
                check(post[i,'control'][1]==[v,old,before,after,raw])
            oracles=[]
            for k in (0,1):
                pred,start,reg,first,got,finished=evidence[k]
                check(start<=reg<=first<=got<=finished)
                exp={j:x for j,x in raw}
                exp[0]=doc[0]+doc[1]+doc[2]+doc[3]
                old_set={j for a,z,j in init if (a,z)==(k,v)}
                new_set={j for a,z,j in final if (a,z)==(k,v)}
                actual=new_set-old_set
                target=set(exp)-old_set
                check(target==({0} if k!=opening else ({0,1,2} if field==3 else {0,3,4})))
                check(actual==(target & allow if mode=='filter' else target))
                check(all(exp[j]==final[k,v,j] for j in new_set))
                check(sum(1 for a,z,j in final.keys()-init.keys() if a==k)==len(actual))
                c=counts[mode+'/'+cause]
                c.update(n=1, completed=allow<=new_set,
                         pair_added=len(actual)>1,success=0 in actual)
                if mode!='full':
                    continue
                full,part,stale,collapsed,n,warning=pred
                check(n==4)
                ctl=pre[i,'control'][1][k]
                cutoff=ctl[3]-ctl[1]
                timing['issue'].append(reg-start)
                timing['delay'].append(first-start-cutoff)
                timing['control'].append(cutoff)
                for name,(low,high) in (('index',full),('partial',part),('stale',stale),
                                       ('unversioned',(collapsed,collapsed))):
                    z=counts[name]
                    exact=set(low)==actual==set(high)
                    z.update(n=1,exact=exact,covered=set(low)<=actual<=set(high),
                             early=exact and reg-start<=250_000_000 and reg<first,
                             fast=exact and reg-start<cutoff and reg<first)
                check((warning=='some')==bool(actual-allow))
                z=counts['index/'+group]
                z.update(n=1,exact=full==[sorted(actual)]*2,stale_unknown=stale==[[],list(range(5))],
                         ties=reg==first,wrong_version=collapsed!=sorted(actual))
                aim=field if k==opening and cause in ('purpose','permitted') else 0
                effect=3 if 1 in full[0] else (5 if 3 in full[0] else 0)
                check(effect==(field if k==opening else 0))
                oracles.append((n,effect))
                for name,guesses in (('effect',{effect}),('scope',{effect if warning=='some' else 0}),
                                     ('optional',{0,effect})):
                    labels[name+'/q'+str(aim)].update(
                        n=1,exact=guesses=={aim},excluded=aim not in guesses,
                        uncertain=len(guesses)>1)
                # Omit the case index and timing. Include the document, actual
                # recipient, all visible positions, the version and the entitlement.
                conflict=(tuple(doc),k,v,tuple(sorted(allow)),
                          tuple(sorted((z,j) for a,z,j in init if a==k)))
                patterns[conflict][aim]+=1
            if mode=='full':
                check(oracles[0][0]==oracles[1][0])
                counts['pairs'].update(n=1,equal_count=oracles[0][0]==oracles[1][0],
                                      different_effect=oracles[0][1]!=oracles[1][1])
    counts['same_observations'].update(
        groups=len(patterns),ambiguous=sum(len(c)>1 for c in patterns.values()),
        ceiling=sum(max(c.values()) for c in patterns.values()),n=sum(c.total() for c in patterns.values()))
    return dict(scores=counts,phases=labels,time_ns={k:summary(v) for k,v in timing.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(judge(),indent=2,sort_keys=True)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes()==raw)
    print(H(raw))
