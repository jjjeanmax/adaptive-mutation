"""Local embedded observer, paired and randomized within the operation."""
import gzip
from pathlib import Path
import sys
from collect130 import (Access, FUNCTIONS, SystemRandom, Invocation, clock, design, digest,
                        enrollment, get_context, pack, pull, require, table, token_hex)
from phase_local_row import LocalRow, UNKNOWN


def process(db, n, eager, handler, target, gate, key, tracker=None):
    db.execute('DELETE FROM sink')
    db.commit()
    fn = FUNCTIONS[handler-1]
    gate.wait(timeout=20)
    start = clock()
    cur = db.execute('SELECT k,body FROM source ORDER BY rowid LIMIT ?', (n,))
    row = cur.fetchone()
    data = (row[0], row[1]) if eager else row
    if tracker is None:
        value = fn(data)
        receipt = None
    else:
        probe = Access(data)
        value = fn(probe)
        loaded = 3 if eager else probe.mask
        kind = {str:3, bytes:4, int:1}[type(value)]
        if kind == 1 and value in (0, 1):
            kind = 2
        seen = clock()
        view = tracker.first(key, start, seen, target, kind, loaded, probe.mask)
        issued = clock()
        local = tracker.delivered(view, start, issued)
        delivered = clock()
        if delivered >= start+250_000_000:
            local = UNKNOWN
        receipt = (loaded, probe.mask, kind, local, seen, issued, delivered)
    batch = [(row[0], value, target)]
    batch.extend((r[0],fn((r[0],r[1]) if eager else r),target) for r in cur)
    db.executemany('INSERT INTO sink VALUES(?,?,?)',batch)
    db.commit()
    end = clock()
    output = [[k,v.hex() if type(v) is bytes else v,t]
              for k,v,t in db.execute('SELECT k,v,dest FROM sink ORDER BY k')]
    return start,end,digest(output),receipt


def worker(control,gate):
    db = table(True)
    try:
        while (item:=control.recv()) is not None:
            n,cache,first,jobs = item
            archive,seen = [],[]
            for key,version,owner,h,dest,plan in jobs:
                active = enrollment(db,key,version,owner)
                tracker = LocalRow(plan,active,complete=True,exercise=True)
                prepared = clock()
                runs = {}
                for measured in (first,1-first):
                    runs[measured] = process(db,n,cache,h,dest,gate,key,
                                              tracker if measured else None)
                a,b,d,proof = runs[1]
                x,y,e,_ = runs[0]
                loaded,used,kind,answer,t,i,r = proof
                seen.append(dict(key=key,version=plan.version,registered=plan.recipient,
                                 exec_version=active.version,exec_owner=active.recipient,
                                 exec_at=active.available,receiver=dest,mask=loaded,kind=kind,
                                 used=used,refined=answer.used,full=answer.loaded,shape=answer.shape,
                                 t=[plan.available,prepared,a,t,t,i,r]))
                archive.append(dict(key=key,start=a,end=b,digest=d,control_start=x,
                                    control_end=y,control_digest=e))
            control.send(seen)
            control.send(archive)
    finally:
        db.close()


def collect(folder):
    rng = SystemRandom()
    cases = design(rng)
    db = table(False)
    ctx = get_context('spawn')
    gate = ctx.Barrier(2)
    a,b = links = [ctx.Pipe() for _ in range(2)]
    workers = [ctx.Process(target=worker,args=(port[1],gate)) for port in links]
    folder.mkdir(exist_ok=False)
    try:
        for proc in workers:
            proc.start()
        with gzip.open(folder/'seen.jsonl.gz','xb',compresslevel=3) as out, \
                gzip.open(folder/'truth.jsonl.gz','xb',compresslevel=3) as refs:
            for n,cache,rep,bits,handlers in cases:
                sid = token_hex(8)
                first = rng.randrange(2)
                jobs,records = [],[]
                for i,(bit,h) in enumerate(zip(bits,handlers,strict=True)):
                    k = Invocation(sid,'ab'[i//2],1+i%2,token_hex(8))
                    version = token_hex(8)
                    owner = rng.randrange(3)
                    recipient = (owner+rng.choice((1,2)))%3 if bit else owner
                    jobs.append((k,version,owner,h,recipient,enrollment(db,k,version,owner)))
                    records.append(dict(version=version,owner=owner,handler=h,n=n,
                                        receiver=recipient,cache=cache,rep=rep,first=first))
                a[0].send((n,cache,first,jobs[:2]))
                b[0].send((n,cache,first,jobs[2:]))
                out.write(pack(pull(a[0])+pull(b[0]))+b'\n')
                measured = pull(a[0])+pull(b[0])
                refs.write(pack([fact|job for fact,job in zip(measured,records,strict=True)])+b'\n')
        for link in links:
            link[0].send(None)
        for proc in workers:
            proc.join(20)
            require(proc.exitcode == 0,'worker exit')
    finally:
        db.close()
        for proc in workers:
            if proc.is_alive():
                proc.terminate()
                proc.join(5)


if __name__ == '__main__':
    collect(Path(sys.argv[1]))
