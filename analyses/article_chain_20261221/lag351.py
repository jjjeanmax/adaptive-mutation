"""Post-hoc timing bounds for a one-shot executor sampling at packet receipt."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score351 as s
from score351 import verify


def audit():
    sent,seen=s.load()
    same={}
    items=defaultdict(Counter)
    gates=defaultdict(Counter)
    cases=list(s.h.cases())
    for (i,arm,mode,lines),(_,_,_,tx),(_,_,_,rx) in zip(cases,sent,seen,strict=True):
        if arm in ('control','empty'):
            for k,(a,b) in enumerate(zip(tx,rx,strict=True)):
                for j,(x,y) in enumerate(zip(a,b,strict=True)):
                    same[arm,i,k,j]=y[4]-x[1]
    for (i,arm,mode,lines),(_,_,_,tx),(_,_,_,rx) in zip(cases,sent,seen,strict=True):
        key=mode+'/'+arm
        local=defaultdict(Counter)
        for k,(plan,a,b) in enumerate(zip(lines,tx,rx,strict=True)):
            for j,((_,_,q),x,y) in enumerate(zip(plan,a,b,strict=True)):
                _,begin,put,ready,posted,m,w,back,code,number,end=x
                _,arrival,checked,reg,start,done,value,total,reply=y
                deadline=same['control',i,k,j]+begin
                ok=w==1<<q
                verify(reg>=checked>=arrival)
                d=dict(n=1, ceiling=arrival<deadline, checked=checked<deadline, before=reg<deadline,
                       early=ok and arrival<deadline, control_at=put<deadline,
                       equal=reg==start, received=ok and bool(value),
                       after_check=checked>=deadline, late_read=checked<deadline<=reg,
                       no_sample=reg<deadline and not value, ambiguous=reg<deadline and bool(value) and not ok,
                       tick=reg<deadline and bool(value) and ok and reg==start,
                       limit=reg<deadline and bool(value) and ok and reg<start and reg-begin>250_000_000,
                       good=reg<deadline and bool(value) and ok and reg<start and reg-begin<=250_000_000)
                verify(sum(d[u] for u in ('after_check','late_read','no_sample','ambiguous','tick','limit','good'))==1)
                local[q].update(d)
                items[key].update(d)
        gates[key].update(n=1, **{c:all(v[c]*5>=4*v['n'] for v in local.values())
                                   for c in ('ceiling','checked','early','before','good')})
    prior=json.loads(s.OUT.read_bytes())
    for key,v in items.items():
        if key.split('/')[1] in s.h.ARMS:
            verify(v['good']==prior['counts'][key+'/all/any']['paired'])
    return dict(counts=items,gates=gates)


if __name__=='__main__':
    verify(sys.argv[1:] in ([],['--write']))
    raw=(json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    file=HERE/'lag351.json'
    if sys.argv[1:]:
        with file.open('xb') as f:
            f.write(raw)
    verify(raw==file.read_bytes())
    print(s.sha256(raw).hexdigest())
