"""One attempt to consume at statement entry. Generated integers only.

No action is taken. In mode 3 the service receives the group before the
observer starts, never waits for a decision, and reads only local memory.
"""
from contextlib import contextmanager, closing
from itertools import count, groupby
from multiprocessing import get_context
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture162b as prior
from capture162b import (HERE, LAB, read, save, digest, check, SQL, Receiver,
                        LocalEntry, Invocation, Offer, LIMIT, ALL, r, p, SEAL)
from phase_request_mailbox import SharedGroup, EntryReader

SEED = 163301
SIZES = (256,1)
HEADER = Struct('!7Q')
REPLY = Struct('!13Q')
NAMES = ('local_control','remote_control','before','concurrent','local')


def pins():
    paths = (Path(__file__), HERE/'PLAN163.md', LAB/'phase_request_mailbox.py')
    return prior.pins() | {f.name:digest(f) for f in paths}


@contextmanager
def service(mailbox):
    import apsw
    with closing(apsw.Connection(':memory:')) as raw, closing(apsw.Connection(':memory:')) as traced:
        for db in (raw,traced):
            db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
            db.executemany('INSERT INTO t VALUES(?, ?)',((j,j+1) for j in range(256)))
            for n in SIZES:
                check(len(list(db.execute(SQL,(n,))))==n)
        gate,reader = LocalEntry(), EntryReader(mailbox)
        watch = apsw.SQLITE_TRACE_STMT|apsw.SQLITE_TRACE_ROW
        last = 0

        def serve(mode,gen,first,n,opened,issued,values,arrived):
            nonlocal last
            check(gen>last and n in SIZES and 1<=len(values)<=4096)
            last = gen
            db = raw if mode<2 else traced
            def trace(event):
                nonlocal start,applied,leave,row_at,stmt,mask,present
                if event['code']==apsw.SQLITE_TRACE_STMT:
                    start_at = clock()
                    check(not start and event['sql']==SQL and not event.get('trigger'))
                    start,stmt = start_at,event['id']
                    if mode==3:
                        mask,present = reader.take(binding,opened,start,live=True)
                    else:
                        mask = gate.take(binding,start,live=True)
                        present = armed
                    applied = clock()
                    if applied-opened>=LIMIT:
                        mask,present = ALL,False
                    leave = clock()
                else:
                    first_at = clock()
                    check(start and stmt==event['id'] and not row_at
                          and event['code']==apsw.SQLITE_TRACE_ROW)
                    row_at = first_at
            responses = []
            for j,answer in enumerate(values,1):
                binding = Invocation(first+j-1,gen,j)
                start=applied=leave=row_at=stmt=mask=present=0
                if mode in (2,4):
                    check(1<=answer<=ALL and opened<=issued<=arrived)
                    armed = gate.arm(binding,Offer(binding,opened,issued,answer),arrived)
                    check(armed or arrived-opened>=LIMIT)
                if mode>=2:
                    db.trace_v2(watch,trace)
                cursor = db.cursor()
                begin = clock()
                cursor.execute(SQL,(n,))
                returned = clock()
                if mode>=2:
                    db.trace_v2(0,None)
                row = next(cursor)
                fetched = clock()
                low = clock()
                total = 0 + row[0]
                high = clock()
                for v, in cursor:
                    total += v
                done = clock()
                check(total==n*(n+1)//2 and bool(row_at)==(mode>=2))
                responses.append((binding.attempt,begin,start,applied,leave,row_at,
                                  returned,fetched,low,high,done,mask,int(present)))
            return responses
        yield serve, (apsw.apswversion(),apsw.sqlitelibversion())


def worker(pipe,mailbox):
    with closing(pipe),service(mailbox) as (serve,versions):
        pipe.send(versions)
        while packet := pipe.recv_bytes():
            arrived = clock()
            mode,gen,first,n,opened,issued,width = HEADER.unpack_from(packet)
            payload = packet[HEADER.size:]
            check(mode in (1,2,3) and len(payload)==width and opened<=arrived)
            if mode!=2:
                check(issued==0 and not any(payload))
            results = serve(mode,gen,first,n,opened,issued,payload,arrived)
            pipe.send_bytes(HEADER.pack(mode,gen,first,n,opened,arrived,width)
                            +b''.join(REPLY.pack(*row) for row in results))


@contextmanager
def pair():
    ctx = get_context('spawn')
    box = SharedGroup(ctx,4096)
    owner,peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,box))
    child.start()
    peer.close()
    try:
        check(owner.poll(45))
        versions = owner.recv()
        with service(box) as (local,local_versions):
            check(versions==local_versions)
            yield local,owner,box,versions
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(local,pipe,box,mode,gen,first,n,obs,tick,calls,links):
    width = len(calls)
    opened = clock()
    masks = obs.begin(tick,calls,complete=True) if mode in (2,4) else bytes(width)
    issued = clock() if mode in (2,4) else 0
    published = 0
    if mode in (0,4):
        sent = arrived = clock()
        rows = local(mode,gen,first,n,opened,issued,masks,arrived)
    else:
        packet = HEADER.pack(mode,gen,first,n,opened,issued,width)+bytes(masks)
        sent = clock()
        pipe.send_bytes(packet)
        if mode==3:
            masks = obs.begin(tick,calls,complete=True)
            issued = clock()
            box.publish(gen,first,opened,issued,masks)
            published = clock()
        response = pipe.recv_bytes()
        m,g,a,s,o,arrived,w = HEADER.unpack_from(response)
        check((m,g,a,s,o,w)==(mode,gen,first,n,opened,width))
        rows = list(REPLY.iter_unpack(response[HEADER.size:]))
    before = clock()
    if obs:
        check(obs.finish(links) and obs.valid)
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=before)
    def rel(value):
        return value-opened if value else None
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and arrived<=stamps[0]<=stamps[-1]<=before)
        if obs:
            check(mask==(masks[j] if present else ALL))
        tape.append([*map(rel,stamps),mask,present])
    return ([*map(rel,(issued,published,sent,arrived,before,closed))], tape),masks


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed161.json')==SEAL)
    sealed = read('sealed161')
    check(sealed['model']==digest(HERE/'model161.json') and sealed['names'][0]=='repeat')
    frozen = pins()
    model = r.fitted()
    batches = {}
    rng,first,gen = Random(SEED),1,0
    with pair() as (local,pipe,box,versions):
        for i,run in enumerate(r.b.m.source(root)):
            source = r.b.m.incoming(run)
            lost,*tape = sealed['entries'][f'r08b/{i}']
            expected = r.prior.first.recover(tape,2)[0]
            check(not lost and len(expected)==len(source))
            for n in SIZES:
                receivers = [None,None]+[Receiver(*model,prepared=True) for _ in range(3)]
                records,offset = [],0
                for tick,items in groupby(r.encoded(source),lambda x:x[0]):
                    g = tuple(items)
                    calls,links = tuple(x[1] for x in g),tuple(x[2] for x in g)
                    order,arms = list(range(5)),[None]*5
                    rng.shuffle(order)
                    for mode in order:
                        gen += 1
                        arms[mode],masks = run_group(local,pipe,box,mode,gen,first,n,
                                                     receivers[mode],tick,calls,links)
                        if mode>=2:
                            check(masks==expected[offset:offset+len(g)])
                        first += len(g)
                    records.append((order,arms))
                    offset += len(g)
                check(offset==len(expected))
                batches[f'{n}/{i}'] = p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==24 and first==60881 and gen==51200 and frozen==pins())
    return dict(seed=SEED,pins=frozen,forecasts=SEAL,python=sys.version_info[:3],
                versions=versions,batches=batches,names=NAMES)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times163.json').exists())
    save('times163',collect(Path(sys.argv[1])),sys.argv[2:])
