"""Two-process local observer study. Never exports requests or joins r08b labels."""
from contextlib import closing,contextmanager
from collections import defaultdict
from multiprocessing import get_context
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys
import engine145 as old
from engine145 import (p, f, v, MODES, Query, Witness, Completion, Switches, PreparedObserver,
                       check, digest, save, HERE, receive, SQL)
from phase_request_duration import Durations, extend

SEED = 146120
NAME = 'times146'
SIZES = (1,256,2048)
PACK = Struct('!QQ')
END = Struct('!QQQQQQ')


def pins():
    paths = (Path(__file__),HERE/'PLAN146.md',p.LAB/'phase_request_duration.py')
    return dict(old.pins(),**{f.name:digest(f) for f in paths})


def fit(folder):
    """Fixed empirical 90th percentile, nearest rank, r05 TRAIN only."""
    pool = defaultdict(list)
    model = p.models()
    n = 0
    for i,_,rows,labels,_ in p.runs(folder,None,'train'):
        state = {}
        for (t,(_,sid,_,method),(new,_)),q,x in zip(rows,labels,p.streams(rows,'clean',i),strict=True):
            prev = state.pop(sid,None)
            span = extend(prev,method,t)
            state[new] = span
            if q>0 and p.predict_pair(*model,x)[1]==1<<q:
                pool[q].append(t-span.start)
            n += 1
    check(n==24434 and i==35 and set(pool)==set(range(1,6)))
    return tuple(sorted(pool[k])[(9*len(pool[k])-1)//10] for k in range(1,6))


class Sender(old.Engine):
    """The service only signals entry. No wait for a decision on its execution path."""
    def event(self,e):
        super().event(e)
        if e['code']==self.api.SQLITE_TRACE_STMT:
            self.pipe.send_bytes(PACK.pack(self.token,self.entered))
            self.sent = clock()


def worker(conn):
    import apsw
    with closing(conn),closing(apsw.Connection(':memory:')) as raw,closing(apsw.Connection(':memory:')) as traced:
        for db in raw,traced:
            db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
            db.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(max(SIZES))))
            for n in SIZES:
                check(len(list(db.execute(SQL,(n,))))==n)
        e = Sender(apsw,traced)
        e.pipe = conn
        conn.send((apsw.apswversion(),apsw.sqlitelibversion()))
        while True:
            data = conn.recv_bytes()
            if not data:
                break
            key,code = PACK.unpack(data)
            n,first = divmod(code,2)
            check(n in SIZES)
            for raw_run in (first,1-first):
                if raw_run:
                    at = clock()
                    total = sum(v for v, in raw.cursor().execute(SQL,(n,)))
                    cost = clock()-at
                    check(total==n*(n-1)//2 and cost>0)
                else:
                    e.events = []
                    e.entered = e.done = e.cursor = None
                    e.token = key
                    opened = clock()
                    e.start(n)
                    e.exhaust(n)
                    closed = clock()
                    check(e.events==[1,4])
            conn.send_bytes(END.pack(key,opened,e.sent,e.done,closed,cost))


@contextmanager
def pair():
    ctx = get_context('spawn')
    a,b = ctx.Pipe()
    child = ctx.Process(target=worker,args=(b,))
    child.start()
    b.close()
    try:
        check(a.poll(45))
        versions = a.recv()
        yield a,versions
        a.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        a.close()
        if child.is_alive():
            child.terminate()
            child.join()


def observed(conn,n,rng,serial,k,model,tick,q,svc):
    # Prebind the server line before SQL. The worker knows a fresh token and size only.
    cur,active = Query(*q),Query(*q)
    recipient = model.base.base.owner if k else model.owner
    raw_first = rng.randrange(2)
    opened = clock()
    conn.send_bytes(PACK.pack(serial,n*2+raw_first))
    token,entry = PACK.unpack(conn.recv_bytes())
    at = clock()
    check(serial==token and opened<=entry<=at)
    run = model.read if k else None
    if k:
        mask = run(model.version,tick,q,cur,entry,True,recipient,active,entry,True,svc,svc)
    else:
        mask = receive(model,model.version,tick,q,cur,entry,True,recipient,active,entry,True,svc,svc)
    issued = clock()
    # Local sink, one result per registered ticket, no request back to SQLite.
    sink = (token,active,mask)
    check(sink[0]==serial and sink[1]==q)
    accepted = clock()
    ticket,begin,sent,done,closed,raw = END.unpack(conn.recv_bytes())
    check(ticket==serial and opened<=begin<=entry<=sent<=done<=closed<=clock())
    return sink[2],(raw_first,raw,entry-begin,sent-entry,at-entry,issued-entry,
                    accepted-entry,done-entry,closed-entry)


def replay(conn,n,rows,copies,model,limits,rng,gaps,serial):
    earlier = Switches(PreparedObserver(*model))
    current = Durations(*model,limits)
    objects = {row[1][0]:row[1][2][0] for row in rows}
    statuses = {a[0]:b[1] for _,a,b in rows}
    services = {}
    observations,trace,updates = [],[],[]
    missing = iter(gaps)
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            service = services.setdefault(objects[q.request],len(services))
            first = rng.randrange(2)
            answers = [None,None]
            times = [None,None]
            for k in (first,1-first):
                answers[k],times[k] = observed(conn,n,rng,next(serial),k,
                    current if k else earlier,tick,q,service)
            observations.append((answers[0],*answers[1]))
            trace.append((first,*times))
        batch = []
        for q,after in calls:
            src,bit = copies.get((q.request,q.before,after,objects[q.request]),(None,None))
            w = Witness(q,after,tick,src,bit) if src else None
            gap = next(missing)
            status = 200 if gap else statuses[q.request]
            batch.append((Completion(q,after,status,not gap),w))
        costs = []
        group = tuple(batch)
        for obj in (earlier,current):
            start = clock()
            ok = obj.finish(tick,group,complete=True)
            costs.append(clock()-start)
            check(ok)
        updates.append(costs)
    check(next(missing,None) is None)
    return observations,trace,updates


def sizes(mode):
    return SIZES if mode=='clean' else (256,)


def collect(folder,root):
    import _phase_inline
    import phase_request_checked
    from itertools import count
    check(phase_request_checked._read is _phase_inline.read)
    p.provenance(root)
    frozen = pins()
    model,limits = p.models(),fit(folder)
    batches = {}
    rng = Random(SEED)
    serial = count(1)
    with pair() as (conn,versions):
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            check(len(copies)==len(rows))
            for mode in MODES:
                gaps = list(p.m.losses(len(rows),mode,i)) if mode!='empty' else [True]*len(rows)
                for n in sizes(mode):
                    result = replay(conn,n,rows,copies,model,limits,rng,gaps,serial)
                    batches[f'{n}/{mode}/{i}'] = tuple(p.coded(x) for x in result)
    check(frozen==pins() and len(batches)==72 and next(serial)==73057)
    return dict(pins=frozen,seed=SEED,limits=limits,python=list(sys.version_info[:3]),
                versions=versions,batches=batches)


if __name__=='__main__':
    check(sys.argv[3:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
