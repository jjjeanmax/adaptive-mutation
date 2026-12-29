"""Source pre-read assessment, two distinct workers. Synthetic data only."""
from contextlib import ExitStack, closing
from multiprocessing import get_context
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from live323 import Job, Need, document, check, save
from phase_source_rows import packet, unpack, release

DEST = tuple(HERE / (stem+"323b.json") for stem in ("design","records","outcomes"))


def design():
    rng = random.Random(323184)
    pairs = []
    for v in range(21,41):
        positions = rng.sample(range(16),16)
        for field in (3,5):
            for case in range(1,13):
                pairs.append((v,field,case,positions[:8],positions[8:]))
    rng.shuffle(pairs)
    serial = 0
    for v,f,c,a,b in pairs:
        for policy in rng.sample(range(5),5):
            serial += 1
            yield serial,v,f,c,policy,a,b


def worker(side,pipe,path):
    with pipe, closing(sqlite3.connect(path)) as db:
        db.execute("create table retained(job integer,pos integer,value integer,primary key(job,pos))")
        db.execute("create table inbox(job integer primary key,payload blob not null)")
        db.commit()
        pipe.send(side)
        last = 0
        while True:
            config = pipe.recv()
            if config is None:
                return
            start = now()
            owner,waiting = config
            check(owner.attempt==last+1 and owner.consumer==side)
            last = owner.attempt
            pending = Need(owner,waiting)
            ready = now()
            pipe.send((pending,start,ready))
            envelope,change,cancel,keep,blob = pipe.recv()
            arrived = now()
            check(envelope==owner)
            # Archive the exact payload separately from computed results. The
            # application does not need to touch the incoming bytes if cancelled.
            use = calculated = commit = 0
            used = ()
            result = ()
            if not cancel:
                use = now()
                data = {j:(x,y) for j,x,y in unpack(blob)}
                choice = waiting if change is None else change
                used = tuple(j for j in choice if j in data)
                result = tuple((j,data[j][int(owner.field==5)]*(j+2)+owner.version)
                               for j in used)
                calculated = now()
                if keep and result:
                    db.executemany("insert into retained values(?,?,?)",
                                   ((last,j,value) for j,value in result))
                    db.commit()
                    commit = now()
            end = now()
            db.execute("insert into inbox values(?,?)",(last,blob))
            db.commit()
            pipe.send((arrived,use,calculated,commit,end,used))


def capture(path,program):
    records,outcomes = [],[]
    ctx = get_context("spawn")
    origin = now()
    paths = [path / f"worker-{s}.db" for s in range(2)]
    for v in range(21,41):
        (path / f"v{v}.bin").write_bytes(document(v))
    with ExitStack() as stack:
        pipes,children = [],[]
        for side,db in enumerate(paths):
            channel,client = ctx.Pipe()
            pipes.append(stack.enter_context(channel))
            child = ctx.Process(target=worker,args=(side,client,db),daemon=True)
            child.start()
            client.close()
            children.append(child)
        check(len({c.pid for c in children})==2)
        for side,p in enumerate(pipes):
            check(p.poll(30) and p.recv()==side)
        for serial,v,field,case,arm,*parts in program:
            source = path / f"v{v}.bin"
            jobs = [Job(serial,v,s,field) for s in range(2)]
            orders = [tuple(x) for x in parts]
            swap = [orders[1-s][:2]+orders[s][2:] for s in range(2)]
            planned = swap if case in (3,4,6,7,8,11,12) else orders
            actual = swap if case in (3,4,5,7,8,11,12) else orders
            known = swap if case==11 else orders
            messages = [(jobs[s],planned[s]) for s in range(2)]
            dispatch = now()
            for pipe,msg in zip(pipes,messages,strict=True):
                pipe.send(msg)
            observed = []
            for s,pipe in enumerate(pipes):
                check(pipe.poll(20))
                need,start,ready = pipe.recv()
                check(need.job==jobs[s] and dispatch<=start<=ready)
                if arm in (0,3) or case==7:
                    need = None
                elif case==8:
                    need = Need(need.job._replace(version=v+1),need.rows)
                observed.append((need,start,ready))
            decisions = [release(jobs[s],known[s],observed[s][0],arm,now) for s in range(2)]
            left = now()
            doc = source.read_bytes()
            right = now()
            sent = []
            for s,pipe in enumerate(pipes):
                change = actual[s] if planned[s]!=actual[s] else None
                body = packet(doc,known[s],decisions[s][-1])
                message = (jobs[s],change,case==9,case!=10,body)
                sent.append(now())
                pipe.send(message)
            for s,pipe in enumerate(pipes):
                check(pipe.poll(20))
                later = pipe.recv()
                need,start,ready = observed[s]
                issued,got,reg,narrow,wide,limit = decisions[s]
                check(ready<=left<=right<=sent[s]<=later[0])
                def relative(points):
                    return tuple(p-origin if p else 0 for p in points)
                stamp = relative((dispatch,start,ready,issued,got,reg,left,right,sent[s]))
                records.append((serial,s,*stamp,need.rows if need else None,narrow,wide,limit,
                        need.job.version if need else None,need.job.consumer if need else None,known[s]))
                outcomes.append((serial,s,*relative(later[:5]),later[5]))
        for p in pipes:
            p.send(None)
        for child in children:
            child.join(20)
            check(child.exitcode==0)
            child.close()
    retained,inbox = {},{}
    for side,db in enumerate(paths):
        with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as reader:
            check(reader.execute("pragma integrity_check").fetchall()==[("ok",)])
            for job,j,value in reader.execute("select job,pos,value from retained order by job,pos"):
                retained.setdefault((job,side),[]).append((j,value))
            for job,payload in reader.execute("select job,payload from inbox"):
                inbox[job,side] = unpack(payload)
    outcomes = [(*row,retained.pop(row[:2],[]),inbox.pop(row[:2])) for row in outcomes]
    check(not inbox and not retained and len(records)==len(outcomes)==2*len(program))
    return records,outcomes


if __name__=="__main__":
    check(sys.argv[1:]==["--collect-once"] and not any(p.exists() for p in DEST))
    plan = list(design())
    save(DEST[0],plan)
    with tempfile.TemporaryDirectory(prefix="source323-") as home:
        for target,rows in zip(DEST[1:],capture(Path(home),plan),strict=True):
            save(target,rows)
