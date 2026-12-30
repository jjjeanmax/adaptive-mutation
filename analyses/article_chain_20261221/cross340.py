"""Independent primary counts from local traces. Do not import scoring functions."""
from pathlib import Path
import sys
import json
import zlib
from bisect import bisect_right
from decimal import Decimal
from collections import Counter, defaultdict
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture340n as c
from capture340n import check,cap,digest,HERE,b64decode

DEST=HERE/'cross340.json'


def D(x):
    return Decimal(str(x))


def audit(root):
    cap.audit.provenance(root)
    pin=json.loads((HERE/'seal340n.json').read_bytes())['sha256']
    check(pin==digest(c.DEST))
    sealed=json.loads(zlib.decompress(c.DEST.read_bytes()))
    runs=sealed['results']
    ref=json.loads((HERE/'scores340n.json').read_bytes())
    check(ref['pin']==pin)
    totals=defaultdict(Counter)
    sources=defaultdict(set)
    delta=defaultdict(Counter)
    failures=defaultdict(set)
    q2=defaultdict(Counter)
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        clients={x['actual_response_binding']['request_id']:x for x in rec['clients']}
        truth=[(D(t['time_s']),t['state']) for t in rec['truth']]
        starts=[t for t,q in truth]
        labels=[]
        for e in rec['events']:
            if e['source']!='http' or e['target']=='peer' or D(e['received_s'])>=D(rec['observation_end_s']):
                continue
            j=bisect_right(starts,D(e['received_s']))-1
            row=clients[e['request_id']]
            check(j>=0 and row['actor'] in ('legit','agent') and row['status']==e['status'])
            routine=row['actor']=='legit'
            labels.append((0 if routine else truth[j][1],routine))
        for step in (1,3):
            for lag in (30,150):
                k=f'{step}/{lag}'
                for m in range(49):
                    for side in range(2):
                        sub=runs.pop(f'{i}/{m}/{side}/{k}')
                        bits=b64decode(sub['data'],validate=True)
                        check(len(bits)==len(labels)*6)
                        for pos,(x,y) in enumerate(zip(bits[::6],bits[1::6])):
                            if x!=y:
                                q,_=labels[pos]
                                delta[k][str(q)]+=1
                                check(x==63 and y==1<<q)
                                sources[k].add((i,pos))
                        for arm,name in enumerate(('s','early','delay_base','delay_new','intact','delay_intact')):
                            group=k+'/'+name
                            counts=[[0,0,0] for _ in range(6)]
                            obs=totals[group]
                            for val,(q,routine) in zip(bits[arm::6],labels):
                                s=counts[q]
                                s[0]+=1
                                s[1]+=val==1<<q
                                s[2]+=not val&(1<<q)
                                if routine:
                                    obs['routine']+=1
                                    obs['routine_exact']+=val==1
                                    obs['routine_excluded']+=not val&1
                            for q,(n,x,y) in enumerate(counts):
                                check(n>0)
                                obs.update(n=n,correct=x,excluded=y)
                                if 5*x<4*n or 20*y>n:
                                    failures[group].add((i,side,m))
                                if i==11 and side==1 and q==2 and name in ('early','s','delay_new'):
                                    q2[group][f'{x}/{n}']+=1
    check(not runs)
    for group,obs in totals.items():
        key,name=group.rsplit('/',1)
        g=ref['groups'][key]
        row=g['totals']['primary/'+name]
        modes=g['modes']['primary/'+name]
        check(all(row[f]==obs[f] for f in ('n','correct','excluded')))
        obs['trials']=392-len(failures[group])
        obs['modes']=49-len({m for i,side,m in failures[group]})
        check(all(obs[f]==modes[f] for f in ('trials','modes')))
    return dict(columns=totals,delta=delta,q2=q2,
                distinct={k:len(v) for k,v in sources.items()},
                unique=len(set.union(*sources.values())),sha256=pin)


if __name__=="__main__":
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1])),sys.argv[2:]==['--write']))
