"""Passive experiment 344S. Pre-existing bindings, one serial task per stream."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture344 as g
from capture344 import m,r,check,H,ROOT

OUT=ROOT/'start344.z'
ARMS=('original','first','fragment')


def pins():
    raw=g.OUT.read_bytes()
    check(H(raw)==json.loads((HERE/'seal344.json').read_bytes())['sha256'])
    return g.pins() | {f.name:H(f.read_bytes()) for f in
        (HERE/'PLAN344S.md',Path(__file__),HERE/'score344s.py',HERE/'seal344.json')}


def train():
    rows=list(g.c.c.training())
    check(len(rows)==672)
    stats=defaultdict(Counter)
    for row in rows:
        number=0
        life=0
        for op,status,q in row:
            if op=='O':
                number+=1
                life=m.DEPTH if status==200 else 0
            elif life:
                stats['any',op][q]+=1
                if number==1:
                    stats['first',op][q]+=1
                life=life-1 if status==200 else 0
    table={key:sum(1<<q for q in counts) for key,counts in stats.items()
           if sum(counts.values())>=m.SUPPORT}
    return m.Marginal(rows[:144],rows[144:]),table,stats


class Task:
    def __init__(self,model,table):
        self.base=model.stream()
        self.table=table
        self.new=True
        self.life=0

    def issue(self,method,op):
        a=self.base.issue(method,op)
        self.pending=op
        if not self.life or op in (None,'O'):
            return a,a,a
        b=self.table.get(('first',op),a)
        return a,b,a|b|self.table.get(('any',op),a)

    def finish(self,status):
        self.base.finish(status)
        if self.new and self.pending=='O' and status==200:
            self.life=m.DEPTH
        elif status!=200 or self.pending in (None,'O'):
            self.life=0
        else:
            self.life=max(0,self.life-1)
        self.new=False


def routine(model,table,events):
    tasks={}
    out=[]
    for (_,q,*_),op in events:
        if q.before not in tasks:
            tasks[q.before]=Task(model,table)
        s=tasks[q.before]
        out.append(s.issue(q.method,op))
        grants,rep=next(events)
        if grants is None:
            res=rep[0]
            check(res.token==q.token and res.after==q.before)
            s.finish(res.status)
        else:
            proof=r.ingress.reconcile(q,grants)
            check(proof is not None and op=='O' and proof[1])
            after=proof[0].after
            check(after not in tasks)
            tasks[after]=tasks.pop(q.before)
            s.finish(200)
    check(len(tasks)==2 and len(out)==9)
    return out[-5:]


def old():
    for split,name,group in g.c.c.m.history():
        if split!='train':
            for case,_ in group:
                yield name,case


def archive(record,i,mode):
    tasks={}
    failed=set()
    lines=[]
    inputs=g.inputs(record,i,mode)
    for j,((_,q,*_),op) in enumerate(inputs):
        if q.before not in tasks:
            # After an unconfirmed rotation Split stops accepting new keys.
            if failed:
                break
            check(len(lines)<2)
            tasks[q.before]=len(lines)
            lines.append([])
        k=tasks[q.before]
        grants,rep=next(inputs)
        if k in failed:
            continue
        if grants is None:
            res=rep[0]
            check(res.token==q.token and q.before==res.after)
            status=res.status
        else:
            proof=r.ingress.reconcile(q,grants)
            if proof is None:
                failed.add(k)
                status=None
            else:
                status=200 if proof[1] else 401
                if proof[1]:
                    after=proof[0].after
                    check(after not in tasks)
                    tasks[after]=tasks.pop(q.before)
        lines[k].append((op,status,j))
    return lines


def predict(model,table,row):
    parts=[]
    s=None
    for j,(op,status,_) in enumerate(row):
        if op=='O':
            s=Task(model,table)
            ans=s.issue('POST',op)
            check(len(set(ans))==1)
            s.finish(status)
            if s.life:
                parts.append([j,[]])
        elif s is not None and s.life:
            parts[-1][1].append(s.issue(g.method(op),op))
            s.finish(status)
    return parts


def collect():
    pin=pins()
    check(not OUT.exists())
    model,table,_=train()
    routine_rows=[]
    for case in g.v.h.b.cases():
        a,b=[routine(model,table,g.routine(*case,x)) for x in (False,True)]
        check(a==b)
        routine_rows.append(a)
    results=[]
    for name,row in old():
        results.append((name,row[0][0] if row else '',predict(model,table,row)))
    starts=Counter()
    for i,rec in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        for mode in r.cap.MODES:
            for row in archive(rec,i,mode):
                starts[str(row[0][0])]+=1
                if mode=='clean':
                    check(all(op is not None for op,_,_ in row))
                    results.append(('r08',row[0][0],predict(model,table,row)))
    check(pin==pins() and len(routine_rows)==450)
    package=dict(pins=pin,routine=routine_rows,starts=starts,results=results)
    with OUT.open('xb') as f:
        f.write(zlib.compress(json.dumps(package,sort_keys=True,separators=(',',':')).encode(),9))
    print(H(OUT.read_bytes()),len(results),dict(starts))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    collect()
