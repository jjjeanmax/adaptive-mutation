"""New local reads under two handoff schedules. No phase references or client returns."""
from contextlib import closing
from pathlib import Path
from random import Random
import sys
import sequence144 as original
from sequence144 import (p, f, v, MODES, SIZES, save, digest, check, HERE, Query,
                         Completion, Witness, Switches, PreparedObserver, receive, clock)
from phase_request_checkpoint import Active, Checkpoint, ALL

TRACE = 'd25e2957348d36c727e020da480d43e7990ee1ca329c02e4d76e076fb157ebea'
NAME = 'times145'
SEED = 145501
SQL = 'SELECT v FROM t WHERE k < ?'


def pins():
    return dict(original.pins(),**{f.name:digest(f) for f in
                (Path(__file__),HERE/'PLAN145.md',p.LAB/'phase_request_checkpoint.py')})


class Engine:
    """One serialized connection, one fresh cursor per attempt, no nested reads."""
    def __init__(self,apsw,conn):
        self.conn = conn
        self.api = apsw
        self.statement = None
        self.cursor = None
        conn.trace_v2(apsw.SQLITE_TRACE_STMT|apsw.SQLITE_TRACE_PROFILE,self.event)

    def event(self,e):
        at = clock()
        check(e['connection'] is self.conn and self.cursor is not None)
        if e['code']==self.api.SQLITE_TRACE_STMT:
            check(not e.get('trigger') and e['sql']==SQL and self.statement is None
                  and self.entered is None)
            self.statement,self.entered = e['id'],at
            self.events.append(1)
        else:
            check(e['code']==self.api.SQLITE_TRACE_PROFILE and self.statement is not None
                  and e['id']==self.statement and self.done is None)
            self.statement,self.done = None,at
            self.events.append(4)

    def arm(self,q,service):
        check(self.statement is None)
        self.token,self.q,self.service = object(),Query(*q),service
        self.events = []
        self.entered = self.done = self.cursor = None

    def snapshot(self):
        # Even with a lost final notice, an exhausted cursor has no live VM.
        return self.live(self.statement is not None)

    def live(self,announced):
        try:
            running = announced and self.cursor.has_vdbe
        except self.api.ExecutionCompleteError:
            running = False
        return Active(self.token,self.q,self.service,self.entered,running)

    def start(self,n):
        self.cursor = self.conn.cursor()
        self.cursor.execute(SQL,(n,))
        check(self.events in ([1],[2,1]))

    def exhaust(self,n):
        total = sum(v for v, in self.cursor)
        check(total==n*(n-1)//2 and self.done is not None and self.statement is None)


def setup(apsw,raw,traced):
    for conn in (raw,traced):
        conn.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        conn.executemany('INSERT INTO t VALUES(?,?)',((j,j) for j in range(256)))
        for n in SIZES:
            check(len(list(conn.execute(SQL,(n,))))==n)
    return raw,Engine(apsw,traced)


def probe(engine,n,q,service):
    # Fixed positive marker tests rejection, even if the primary mask was ALL.
    engine.arm(q,service)
    opened = clock()
    def issue(token):
        return Checkpoint(token,q,service,opened,8)
    early,wrong,late,blind,valid = (issue(token) for token in
                                   (engine.token,object(),engine.token,engine.token,engine.token))
    not_yet = early.take(engine.snapshot)
    engine.start(n)
    other = wrong.take(engine.snapshot)
    first = valid.take(engine.snapshot)
    duplicate = valid.take(engine.snapshot)
    engine.exhaust(n)
    after = late.take(engine.snapshot)
    hidden = blind.take(lambda:engine.live(True))
    check(engine.events==[1,4])
    return not_yet,other,first,duplicate,after,hidden


def measure(db,n,tick,q,svc,models,rng):
    raw,engine = db
    order = [0,1,2,3]
    rng.shuffle(order)
    out = [None]*4
    masks = [None]*2
    for k in order:
        if k==0:
            start = clock()
            total = sum(v for v, in raw.cursor().execute(SQL,(n,)))
            out[0] = clock()-start
            check(total==n*(n-1)//2)
            continue
        engine.arm(q,svc)
        model = models[k-2] if k>=2 else None
        start = clock()
        if k!=3:
            engine.start(n)
        if model is not None:
            # Handler is open before SQL. The engine is checked only at take.
            a = receive(model,model.version,tick,q,engine.q,start,True,model.owner,
                        engine.q,start,True,svc,engine.service)
            ticket = Checkpoint(engine.token,q,svc,start,a)
            issued = clock()
            engine.events.append(2)
            if k==3:
                engine.start(n)
            value = ticket.take(engine.snapshot)
            received = clock()
            engine.events.append(3)
            masks[k-2] = a,value
        engine.exhaust(n)
        end = clock()
        check(engine.events=={1:[1,4],2:[1,2,3,4],3:[2,1,3,4]}[k])
        if k==1:
            out[k] = (engine.events,engine.entered-start,engine.done-start,end-start)
        else:
            out[k] = (engine.events,engine.entered-start,issued-start,received-start,engine.done-start,end-start)
    return (*masks,probe(engine,n,q,svc)),(order,*out)


def replay(db,n,rows,copies,model,rng,gaps):
    models = tuple(Switches(PreparedObserver(*model)) for _ in range(2))
    observations = []
    trace = []
    updates = []
    services = {}
    objects = {row[1][0]:row[1][2][0] for row in rows}
    statuses = {a[0]:b[1] for _,a,b in rows}
    missing = iter(gaps)
    for tick,calls in f.groups(rows):
        for q,_ in calls:
            service = services.setdefault(objects[q.request],len(services))
            answers,times = measure(db,n,tick,q,service,models,rng)
            observations.append(answers)
            trace.append(times)
        batch = []
        for q,after in calls:
            src,bit = copies.get((q.request,q.before,after,objects[q.request]),(None,None))
            w = Witness(q,after,tick,src,bit) if src else None
            gap = next(missing)
            status = 200 if gap else statuses[q.request]
            batch.append((Completion(q,after,status,not gap),w))
        group = tuple(batch)
        costs = []
        for obj in models:
            start = clock()
            ok = obj.finish(tick,group,complete=True)
            costs.append(clock()-start)
            check(ok)
        updates.append(costs)
    check(next(missing,None) is None)
    return observations,trace,updates


def collect(root):
    import apsw
    import _phase_inline
    import phase_request_checked
    check(phase_request_checked._read is _phase_inline.read)
    p.provenance(root)
    frozen = pins()
    check(digest(HERE/'times144.json')==TRACE)
    model = p.models()
    batches = {}
    rng = Random(SEED)
    with closing(apsw.Connection(':memory:')) as raw, closing(apsw.Connection(':memory:')) as traced:
        db = setup(apsw,raw,traced)
        for i,r in enumerate(p.m.source(root)):
            rows = p.m.incoming(r)
            copies = {k:(src,bit) for k,src,bit in v.s.a.support(r['events'])}
            check(len(copies)==len(rows))
            for mode in MODES:
                gaps = list(p.m.losses(len(rows),mode,i)) if mode!='empty' else [True]*len(rows)
                for n in SIZES:
                    answers,trace,updates = replay(db,n,rows,copies,model,rng,gaps)
                    key = f'{n}/{mode}/{i}'
                    batches[key] = (p.coded(answers),p.coded(trace),p.coded(updates))
    check(frozen==pins() and len(batches)==96)
    return dict(pins=frozen,seed=SEED,earlier=TRACE,python=list(sys.version_info[:3]),
                apsw=apsw.apswversion(),sqlite=apsw.sqlitelibversion(),batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/(NAME+'.json')).exists())
    save(NAME,collect(Path(sys.argv[1])),sys.argv[2:])
