"""Two local workers request and consume rows of one immutable synthetic snapshot."""
from contextlib import ExitStack, closing
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import random
import sqlite3
import struct
import sys
import tempfile
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path.insert(0,str(LAB))
from phase_row_dependency import Job, Need, estimate, comparison, selected

WIRE = struct.Struct("<32I")
DEST = tuple(HERE / (stem+"323.json") for stem in ("design","records","outcomes","evidence"))


def check(ok):
    if not ok:
        raise ValueError("invalid trial")


def design(count):
    rng = random.Random(323620)
    queue = []
    for version in range(1,count+1):
        ids = rng.sample(range(16),16)
        for field in (3,5):
            for case in range(1,11):
                queue.append((version,field,case,ids[:8],ids[8:]))
    rng.shuffle(queue)
    serial = 0
    for v,f,c,a,b in queue:
        for policy in rng.sample(range(5),5):
            serial += 1
            yield serial,v,f,c,policy,a,b


def document(v):
    return WIRE.pack(*(x for j in range(16)
                       for x in (100000*v+13*j+7,(v+3)*(j+17)+11)))


def apply_payload(blob,field,version,rows):
    column = int(field==5)
    return tuple((j,struct.unpack_from("<I",blob,8*j+4*column)[0]*(j+2)+version)
                 for j in rows)


def accept(report,owner,arm):
    got = now()
    gate = comparison(owner,report,arm)
    return got,gate


def worker(side,pipe,path):
    with pipe, closing(sqlite3.connect(path)) as db:
        db.execute("create table results(job integer,pos integer,value integer,primary key(job,pos))")
        db.commit()
        pipe.send(side)
        last = 0
        while True:
            config = pipe.recv()
            if config is None:
                return
            start = now()
            owner,order,waiting,arm,claim = config
            check(owner.attempt==last+1 and owner.consumer==side)
            last = owner.attempt
            # The source can start as soon as both have opened a dependency.
            ready = now()
            pipe.send((owner,ready))
            request = None
            issued = got = registered = narrow = wide = 0
            gate = -1
            ver = slot = None
            if arm:
                need = None
                if claim is not None:
                    need = Need(owner._replace(version=claim),waiting)
                    request,ver,slot = need.rows,need.job.version,need.job.consumer
                proposal = estimate(owner,order,need)
                issued = now()
                got,gate = accept(proposal,owner,arm)
                narrow,wide = proposal.forced,proposal.cautious
                decision = (owner,gate,narrow,wide)
                registered = now()
            # No access to routing changes or cancellation until after prediction.
            envelope,change,cancel,keep,blob = pipe.recv()
            arrived = now()
            check(envelope==owner)
            if arm:
                check(decision[0]==envelope)
                gate = decision[1]
            used = () if cancel else selected(order,waiting if change is None else change,gate)
            use = calculated = commit = 0
            result = ()
            if used:
                use = now()
                result = apply_payload(blob,owner.field,owner.version,used)
                calculated = now()
                if keep:
                    db.executemany("insert into results values(?,?,?)",
                                   ((last,j,value) for j,value in result))
                    db.commit()
                    commit = now()
            end = now()
            # Audit data travel after the work. The monitor never sees them.
            pipe.send(((start,ready,issued,got,registered,request,narrow,wide,gate,ver,slot),
                       (arrived,use,calculated,commit,end,used),
                       (sha256(blob).hexdigest(),result)))


def capture(path,program):
    records,outcomes,evidence = [],[],[]
    ctx = get_context("spawn")
    origin = now()
    paths = [path / f"worker-{s}.db" for s in range(2)]
    for v in {item[1] for item in program}:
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
            planned = swap if case in (3,4,6,7,8) else orders
            actual = swap if case in (3,4,5,7,8) else orders
            claim = None if case==7 else v+int(case==8)
            messages = [(jobs[s],orders[s],planned[s],arm,claim) for s in range(2)]
            dispatch = now()
            for pipe,msg in zip(pipes,messages,strict=True):
                pipe.send(msg)
            ack = []
            for s,pipe in enumerate(pipes):
                check(pipe.poll(20))
                job,ready = pipe.recv()
                check(job==jobs[s])
                ack.append(ready)
            left = now()
            blob = source.read_bytes()
            right = now()
            for s,pipe in enumerate(pipes):
                change = actual[s] if planned[s]!=actual[s] else None
                pipe.send((jobs[s],change,case==9,case!=10,blob))
            for s,pipe in enumerate(pipes):
                check(pipe.poll(20))
                report,later,proof = pipe.recv()
                start,ready,issued,got,registered,*rest = report
                check(dispatch<=start<=ready==ack[s]<=left<=right<=later[0])
                check(proof[0]==sha256(blob).hexdigest())
                def relative(points):
                    return tuple(p-origin if p else 0 for p in points)
                records.append((serial,s,*relative((dispatch,start,ready,issued,got,
                                                     registered,left,right)),*rest))
                outcomes.append((serial,s,*relative(later[:5]),later[5]))
                evidence.append((serial,s,*proof))
        for p in pipes:
            p.send(None)
        for child in children:
            child.join(20)
            check(child.exitcode==0)
            child.close()
    # Read each worker's database from this separate process, including extras.
    retained = {}
    for side,db in enumerate(paths):
        with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as reader:
            check(reader.execute("pragma integrity_check").fetchall()==[("ok",)])
            for job,j,value in reader.execute("select job,pos,value from results order by job,pos"):
                retained.setdefault((job,side),[]).append((j,value))
    outcomes = [(*row,retained.pop(row[:2],[])) for row in outcomes]
    check(not retained and len(records)==len(outcomes)==len(evidence)==2*len(program))
    return records,outcomes,evidence


def save(path,rows):
    payload = ("[\n"+",\n".join(json.dumps(r,separators=(",",":")) for r in rows)+"\n]\n").encode()
    with path.open("xb") as target:
        target.write(payload)
    print(path.name,len(rows),sha256(payload).hexdigest(),flush=True)


if __name__=="__main__":
    check(sys.argv[1:]==["--collect-once"] and not any(p.exists() for p in DEST))
    plan = list(design(20))
    save(DEST[0],plan)
    with tempfile.TemporaryDirectory(prefix="rows323-") as home:
        for target,rows in zip(DEST[1:],capture(Path(home),plan),strict=True):
            save(target,rows)
