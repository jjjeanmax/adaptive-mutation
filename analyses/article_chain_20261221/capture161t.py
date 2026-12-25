"""Paired, non-actuating local timing. The worker sees only invocation numbers.

Only generated integers are read. The observer never receives control labels,
future group links, returned rows or archived outcomes. Timing starts at
intake of an already formed group, not at an unknown upstream timestamp.
"""
from contextlib import closing,contextmanager
from itertools import count,groupby
from multiprocessing import get_context
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture161 as r
from capture161 import check,digest,HERE,LAB,read,save,Receiver
from capture157b import LocalEntry,Invocation,Offer,ALL,LIMIT,SQL,p

SEAL = '329f5e8afc8c01b17cc12592b2b67e7250bca77becb2ca8cd0cfe6e3b256dabe'
SEED = 161301
SIZES = (256,1)
# Group metadata is common to all arms. The worker advances its own slot.
GROUP = Struct('!4Q')
OFFER = Struct('!6Q')
REPLY = Struct('!13Q')


def pins():
    paths = (Path(__file__), HERE/'model161.json',HERE/'capture157.py',
             HERE/'capture157b.py',LAB/'phase_request_local_entry.py')
    return r.pins() | {f.name:digest(f) for f in paths}


def worker(pipe):
    import apsw
    with closing(pipe), closing(apsw.Connection(':memory:')) as raw, \
         closing(apsw.Connection(':memory:')) as traced:
        for db in (raw,traced):
            db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
            db.executemany('INSERT INTO t VALUES(?, ?)',((j,j+1) for j in range(256)))
            for n in SIZES:
                check(len(list(db.execute(SQL,(n,))))==n)
        gate = LocalEntry()

        def trace(event):
            nonlocal start,applied,leave,row_at,rows,stmt,mask
            if event['code']==apsw.SQLITE_TRACE_STMT:
                start_at = clock()
                check(not start and event['sql']==SQL and not event.get('trigger'))
                start,stmt = start_at,event['id']
                if mode>=2:
                    mask = gate.take(binding,start,live=True)
                    applied = clock()
                    if applied-opened>=LIMIT:
                        mask = ALL
                leave = clock()
            else:
                if not rows:
                    row_at = clock()
                check(start and stmt==event['id'] and event['code']==apsw.SQLITE_TRACE_ROW)
                rows += 1

        traced.trace_v2(apsw.SQLITE_TRACE_STMT|apsw.SQLITE_TRACE_ROW,trace)
        pipe.send((apsw.apswversion(),apsw.sqlitelibversion()))
        last = serial = 0
        while message := pipe.recv_bytes():
            gen,n,mode,width = GROUP.unpack(message)
            check(gen==last+1 and n in SIZES and mode<4 and 0<width<=4096)
            last = gen
            for index in range(1,width+1):
                packet = pipe.recv_bytes()
                arrived = clock()
                serial += 1
                binding = Invocation(serial,gen,index)
                a,g,k,opened,issued,answer = OFFER.unpack(packet)
                offer = Offer(Invocation(a,g,k),opened,issued,answer)
                check(binding==offer.binding and 0<=opened<=issued<=arrived and 1<=answer<=ALL)
                start=applied=leave=row_at=rows=stmt=mask=0
                if mode>=2:
                    armed = gate.arm(binding,offer,arrived)
                    check(armed or arrived-opened>=LIMIT)
                db = traced if mode else raw
                cursor = db.cursor()
                begin = clock()
                cursor.execute(SQL,(n,))
                returned = clock()
                ready = rows
                row = next(cursor)
                fetched = clock()
                low = clock()
                total = 0 + row[0]
                high = clock()
                for v, in cursor:
                    total += v
                done = clock()
                check(ready==int(bool(mode)) and total==n*(n+1)//2 and rows==(n if mode else 0))
                pipe.send_bytes(REPLY.pack(serial,arrived,begin,start,applied,leave,row_at,
                                           returned,fetched,low,high,done,mask))


@contextmanager
def pair():
    ctx = get_context('spawn')
    owner,peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,))
    child.start()
    peer.close()
    try:
        check(owner.poll(45))
        versions = owner.recv()
        yield owner,versions
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(pipe,gen,n,mode,serial,obs,tick,calls):
    opened = clock()
    masks = obs.begin(tick,calls,complete=True) if obs else (ALL,)*len(calls)
    issued = clock()
    pipe.send_bytes(GROUP.pack(gen,n,mode,len(calls)))
    tape = []
    for index,answer in enumerate(masks,1):
        a = next(serial)
        packet = OFFER.pack(a,gen,index,opened,issued,answer)
        sent = clock()
        pipe.send_bytes(packet)
        actual,*stamps,mask = REPLY.unpack(pipe.recv_bytes())
        check(a==actual and issued<=sent<=stamps[0] and stamps[-1]<=clock())
        tape.append([sent-opened,*[v-opened if v else None for v in stamps],mask])
    return issued-opened,tape,masks


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed161.json')==SEAL)
    sealed = read('sealed161')
    check(sealed['model']==digest(HERE/'model161.json') and sealed['names'][0]=='repeat')
    frozen = pins()
    model = r.fitted()
    batches = {}
    rng,serial,generations = Random(SEED),count(1),count(1)
    with pair() as (pipe,versions):
        for i,run in enumerate(r.b.m.source(root)):
            source = r.b.m.incoming(run)
            lost,*tape = sealed['entries'][f'r08b/{i}']
            expected = r.prior.first.recover(tape,2)[0]
            check(not lost and len(expected)==len(source))
            for n in SIZES:
                receivers = (None,None,Receiver(*model),Receiver(*model,prepared=True))
                records,offset = [],0
                for tick,items in groupby(r.encoded(source),lambda x:x[0]):
                    g = tuple(items)
                    calls = tuple(row[1] for row in g)
                    order,arms = list(range(4)),[None]*4
                    rng.shuffle(order)
                    for mode in order:
                        cost,events,masks = run_group(pipe,next(generations),n,mode,serial,
                                                      receivers[mode],tick,calls)
                        if mode>=2:
                            check(masks==expected[offset:offset+len(g)])
                        arms[mode] = (cost,events)
                    links = tuple(row[2] for row in g)
                    updates = []
                    for obs in receivers[2:]:
                        start = clock()
                        check(obs.finish(links) and obs.valid)
                        updates.append(clock()-start)
                    records.append((order,updates,arms))
                    offset += len(g)
                check(offset==len(expected))
                batches[f'{n}/{i}'] = p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==24 and next(serial)==48705 and next(generations)==40961)
    check(frozen==pins())
    return dict(seed=SEED,pins=frozen,forecasts=SEAL,python=sys.version_info[:3],
                versions=versions,batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times161.json').exists())
    save('times161',collect(Path(sys.argv[1])),sys.argv[2:])
