"""Passive replay, predictions saved without reference phases."""
from functools import lru_cache
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import conflict342 as c
from conflict342 import check, H, r
import capture326c as v
import phase_request_marginal as m

ROOT = r.BASE/'series344'
OUT = ROOT/'forecast344.z'
LAB = r.cap.a.LAB
ARMS = ('union','compatible','clock','issued_key')


def pins():
    seal=json.loads((HERE/'seal342g.json').read_bytes())['sha256']
    check(H(c.DEST.read_bytes())==seal)
    check(r.digest(v.DEST)==json.loads((HERE/'scores326c.json').read_bytes())['forecasts'])
    check(ROOT.resolve(strict=True).drive.upper()=='G:' and r.ROOT.resolve(strict=True).drive.upper()=='G:')
    prior=c.pins()
    return prior | {f.name:r.digest(f) for f in (Path(__file__),HERE/'PLAN344.md',HERE/'score344.py',
          HERE/'seal342g.json',v.DEST,Path(v.__file__),Path(m.__file__),Path(r.split.__file__),
          Path(r.cap.__file__),Path(r.ingress.__file__),Path(r.cap.p.f.m.__file__))} | {'any':seal}


def method(op):
    return 'GET' if op in 'GDCRX' else 'POST'


def fit():
    rows=list(c.c.training())
    check(len(rows)==672 and sum(map(len,rows))==167974)
    model=m.Marginal(rows[:144],rows[144:])
    base=c.train()[1]
    return model,base


def union(table,options,history):
    live=list(m._members(options))
    if any(v not in table for v in live):
        return m.ALL
    answer=0
    for i,mask in enumerate(history):
        tokens=tuple((u or 1) << (4+5*i) for u in m._members(mask))
        step=[]
        for k in live:
            for t in tokens:
                if k|t in table:
                    step.append(k|t)
                else:
                    answer |= table[k]
        if len(step)>256 or answer==m.ALL:
            return m.ALL
        if not step:
            return answer
        live=step
    for k in live:
        answer |= table[k]
    return answer


def control(base):
    return lru_cache(maxsize=16384)(lambda ops,h: union(base.table,ops,h))


class Lane:
    disabled=False

    def __init__(self,model,other):
        self.model=model
        self.other=other
        self.history=(m.START,)
        self.tick=-1
        self.resolved=()
        self.same=()
        self.bound=-1

    def issue(self,event,*,subtype):
        at,q=event[:2]
        if self.tick!=at:
            self.history=(tuple(reversed(self.resolved))+self.history)[:m.DEPTH]
            self.resolved=[]
            self.same=[]
            self.tick=at
        ops=m.choices(q.method,subtype)
        self.pending=(q,ops)
        h=(tuple(reversed(self.resolved))+self.history)[:m.DEPTH]
        masked=(tuple(reversed(self.same))+self.history)[:m.DEPTH]
        marg=self.model._lookup
        self.row=(self.other(ops,h),marg(ops,h),marg(ops,masked))
        return self.row[0]

    def finish(self,token,*,authorizations=None,ordinary=None):
        q,ops=self.pending
        check(q.token==token and (ordinary is None)!=(authorizations is None))
        if ordinary is None:
            decision=r.ingress.reconcile(q,authorizations)
            if decision is None:
                return False
            ok=decision[1]
            status=200 if ok else 401
            confirmed=m.OPEN
            if ok:
                self.bound=self.tick
        else:
            result=ordinary[0]
            check(result.token==token and result.after==q.before)
            status=result.status
            # Channel absence alone does not identify a hidden POST.
            confirmed=ops
        check(confirmed and confirmed & ops==confirmed)
        self.resolved.append(m.symbols(confirmed,status))
        self.same.append(m.symbols(ops,None))
        return True


def feed(model,other,events):
    reader=r.split.Split(lambda:Lane(model,other))
    data=bytearray()
    last=-1
    for event,op in events:
        at,q=event[:2]
        check(at>=last and (q.kind==0)==(op is None))
        if at!=last:
            active=set(reader.active)
            possible=False
            last=at
        exposed=q.before not in active and possible
        possible|=q.method=='POST' and op in (None,'O')
        first=reader.issue(event,subtype=op)
        if reader.pending and reader.pending[0] not in reader.failed:
            lane=reader.pending[0]
            old,answer,hidden=lane.row
            check(old==first)
            data.extend((old,answer,m.ALL if exposed else hidden,
                hidden if not exposed or lane.bound==at else m.ALL))
        else:
            check(first==m.ALL)
            data.extend((m.ALL,)*4)
        grants,rep=next(events)
        done=reader.finish(q.token,authorizations=grants,ordinary=rep)
        check(done or reader.failed or reader.stop_all)
    return bytes(data)


def inputs(record,idx,mode):
    events=r.cap.stream(record,idx,mode)
    for ev in record['events']:
        if not r.cap.p.direct(ev):
            continue
        at,q=next(events)[:2]
        check(q.token==ev['request_id'])
        if q.kind:
            op={1:'G' if ev['path']=='/' else 'D',2:'C',3:'O',4:'H' if ev['path']=='/handoff' else 'J',
                5:'R',6:'X'}[q.kind]
        else:
            op=None
        yield (at,q,(),None,None,()),op
        grants,rep,drop=next(events)
        check(drop==(not q.kind))
        yield grants,rep
    check(next(events,None) is None)


def routine(order,kinds,step,flip):
    seq=v.h.b.observations('opened',order,kinds,step,reverse=flip)
    types=v.a.ctrl.historical_subtypes('opened',kinds,order)
    for event in seq:
        q=event[1]
        yield event[:2]+((),None,None,()),{2:'C',3:'O',4:types.get(q.token),5:'R'}[q.kind]
        res,bit,size,auth=next(seq)
        if auth:
            yield (v.c.ing.Grant(q.token,q.before,q.service,res.after,bit),),None
        else:
            yield None,(res,bit,size)


def older(model,other,case):
    rows=bytearray()
    streams=[model.stream() for _ in range(3)]
    for j,(op,status,_) in enumerate(case):
        for lane,closed in zip(streams,(status,None if j%16<4 else status,None)):
            x=other(m.choices(method(op),op),lane._history)
            y=lane.issue(method(op),op)
            rows.extend((x,y))
            lane.finish(closed)
    check(rows[::6]==rows[1::6])
    return rows.hex()


def batches():
    for split,name,group in c.c.m.history():
        if split!='train':
            yield 'old',name,group
    for seed in c.c.m.SEEDS:
        for name,group in c.c.m.scenario(seed,'pair'):
            yield 'pair',name,group


def collect():
    pin=pins()
    check(not OUT.exists())
    r.cap.audit.provenance(r.ROOT)
    model,base=fit()
    other=control(base)
    older_rows=[]
    for family,name,group in batches():
        pair=[]
        for case,_ in group:
            data=older(model,other,case)
            pair.append(data[-12:] if family=='pair' else data)
        older_rows.append((family,name,pair))
    check(len(older_rows)==276+384)
    print('held out',len(older_rows),flush=True)
    records=[]
    for idx,record in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        group=[]
        for mode in r.cap.MODES:
            row=feed(model,other,inputs(record,idx,mode))
            check(len(row)>0 and 1<=min(row)<=max(row)<=63)
            if mode=='clean':
                check(row[::4]==row[1::4])
            group.append(row.hex())
        records.append(group)
    check(len(records)==12)
    cases=[]
    for case in v.h.b.cases():
        a,b=[feed(model,other,routine(*case,x)) for x in (False,True)]
        check(a==b and len(a)==36)
        cases.append(a[-20:].hex())
    check(len(cases)==450 and pin==pins())
    payload=dict(pins=pin,records=records,older=older_rows,routine=cases)
    with OUT.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,separators=(',',':'),sort_keys=True).encode(),9))
    print(H(OUT.read_bytes()),len(records),len(older_rows),len(cases))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    collect()
