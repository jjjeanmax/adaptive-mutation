"""Two local processes. Service signals entry only for the signalled control.

No label join, caller roles, policy, network access or file contents in the
observer. Experimental clock offsets and coded masks are the only outputs.
"""
from contextlib import closing, contextmanager
from itertools import count, groupby
from multiprocessing import get_context
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture153 as prior
from capture153 import a, p, Query, Completion, HERE, LAB, read, check, digest, save
from phase_request_dispatch import Dispatch, Submission
from phase_request_history import ALL, LIMIT

PIN = 'ce1e321fc0313ee796bd46e841b337abc7fdfa1f82c431bc8051d0a2745c6476'
SEED = 157301
# mode 0 is the control and mode 2 uses the same service code as mode 0.
CELLS = ((256,'clean'), (1,'clean'), (256,'single'), (256,'bursts'), (256,'empty'))
COMMAND = Struct('!QQQ')
ENTRY = Struct('!QQ')
END = Struct('!QQQQQQQ')
SQL = 'SELECT v FROM t WHERE k < ? ORDER BY k'


def pins():
    paths = (HERE/'PLAN157.md',Path(__file__),LAB/'phase_request_routed.py',
             LAB/'phase_request_dispatch.py')
    return dict(prior.pins(), **{file.name:digest(file) for file in paths})


def worker(pipe):
    import apsw
    with closing(pipe), closing(apsw.Connection(':memory:')) as db:
        db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
        db.executemany('INSERT INTO t VALUES(?, ?)',((j,j+1) for j in range(256)))
        for n in (1,256):
            check(len(list(db.execute(SQL,(n,))))==n)

        def entered(event):
            nonlocal start
            start = clock()
            check(event['sql']==SQL and not event.get('trigger'))
            if signal:
                pipe.send_bytes(ENTRY.pack(seq,start))

        db.trace_v2(apsw.SQLITE_TRACE_STMT,entered)
        pipe.send((apsw.apswversion(),apsw.sqlitelibversion()))
        last = 0
        while raw := pipe.recv_bytes():
            accepted = clock()
            seq,n,signal = COMMAND.unpack(raw)
            check(seq==last+1 and n in (1,256) and signal in (0,1))
            last,start = seq,None
            cursor = db.cursor().execute(SQL,(n,))
            row = next(cursor)
            fetched = clock()
            # Bound the first arithmetic use of a value. No message read
            # or decision-dependent control flow before exhaustion.
            low = clock()
            total = 0 + row[0]
            high = clock()
            for v, in cursor:
                total += v
            done = clock()
            check(total==n*(n+1)//2 and start is not None)
            pipe.send_bytes(END.pack(seq,accepted,start,fetched,low,high,done))


@contextmanager
def pair():
    ctx = get_context('spawn')
    a1, b1 = ctx.Pipe()
    child = ctx.Process(target=worker,args=(b1,))
    child.start()
    b1.close()
    try:
        check(a1.poll(45))
        versions = a1.recv()
        yield a1,versions
        a1.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        a1.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_one(pipe,n,seq,mode,receiver,version,call,expected):
    q,service = call
    # Mode 0 and mode 2 use identical instructions and instrumentation.
    token = receiver.token(version,q.request) if mode else None
    check((token is not None)==bool(mode))
    cur = Query(*q)
    packet = COMMAND.pack(seq,n,int(mode==1))
    opened = clock()
    pipe.send_bytes(packet)
    dispatched = clock()
    if mode==1:
        code,observed_start = ENTRY.unpack(pipe.recv_bytes())
        check(code==seq)
    if mode:
        answer = receiver.observe(version,Submission(token,cur,service,opened),submitted=True)
    identity,accept,start,fetched,lo,hi,done = END.unpack(pipe.recv_bytes())
    check(seq==identity and opened<=accept<=start<=fetched<=lo<=hi<=done<=clock())
    times = (dispatched,accept,start,fetched,lo,hi,done)
    if mode:
        check(answer.issued is not None and dispatched<=answer.issued<=answer.received<=answer.applied)
        check(mode!=1 or (observed_start==start and start<=answer.issued))
        check(answer.mask==(expected if answer.applied-opened<LIMIT else ALL))
        return [*(t-opened for t in times+answer[1:]),answer.mask]
    return [t-opened for t in times]

def replay(pipe,n,rows,model,rng,serial,hidden,frozen):
    receivers = (None,Dispatch(*model),Dispatch(*model))
    services,objects,out = {},{},[]
    groups = []
    for tick,items in groupby(rows,lambda x:x[0]):
        calls,block = [],list(items)
        offset = len(out)
        for _,(request,before,key,method),_ in block:
            service = services.setdefault(key[0],len(services))
            obj = objects.setdefault(key,len(objects))
            calls.append((Query(request,before,obj,method),service))
        versions = [r.register(tick,tuple(calls)) if r else None for r in receivers]
        check(all(v is not None for v in versions[1:]))
        for call in calls:
            results,order = [None]*3,[0,1,2]
            rng.shuffle(order)
            x,y,index = frozen[len(out)]
            expected = ALL if index is None else (x,y)[index]
            for k in order:
                results[k] = run_one(pipe,n,next(serial),k,receivers[k],versions[k],call,expected)
            out.append((order,*results))
        updates = []
        for j,((q,_),(_,_,(after,status))) in enumerate(zip(calls,block,strict=True)):
            gap = hidden[offset+j]
            updates.append(Completion(q,after,200 if gap else status,not gap))
        changes = tuple(updates)
        costs = []
        for r,v in zip(receivers[1:],versions[1:],strict=True):
            at = clock()
            check(r.finish(v,changes,complete=True))
            costs.append(clock()-at)
        groups.append((len(block),*costs))
    check(len(out)==len(hidden)==len(frozen))
    return groups,out


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed153.json')==PIN)
    sealed = read('sealed153')
    frozen = pins()
    check(sealed['pins']==prior.pins())
    model = p.models()
    batches = {}
    rng,serial = Random(SEED),count(1)
    with pair() as (pipe,versions):
        for i,run in enumerate(p.m.source(root)):
            rows = p.m.incoming(run)
            for n,mode in CELLS:
                entry = sealed['cases'][f'r08b/{mode}/{i}']
                values = p.unpack(entry['masks'])
                check(a.sealed(values)==entry)
                batch = replay(pipe,n,rows,model,rng,serial,a.gaps(len(rows),mode,i),values)
                batches[f'{n}/{mode}/{i}'] = p.coded(batch)
            print('recorded',i+1,flush=True)
    check(len(batches)==60 and next(serial)==91321 and pins()==frozen)
    return dict(seed=SEED,pins=frozen,forecasts=PIN,python=sys.version_info[:3],
                versions=versions,batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times157.json').exists())
    save('times157',collect(Path(sys.argv[1])),sys.argv[2:])
