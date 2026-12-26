"""Passive local timing. Producer, observer and actual reader are separate processes."""
from collections import defaultdict
from itertools import permutations
from pathlib import Path
import sqlite3
from struct import Struct
import sys
import capture211 as c
from capture211 import check, digest, HERE, t, p, v, ARCH
from phase_request_history import ALL, LIMIT
from phase_request_routine_history import Support, Window
from stream206 import now
from capture209 import new_feed

SEAL = 'f3992be814f6f6a234152f2005c385a7c9a51869b5fc3b88b925b3cc3f948a23'
SIZE = 256
COUNT = 6088
ARMS = ('control','baseline','conditional')
ORDERS = tuple(permutations(ARMS))
HEAD = Struct('>IIIIIQQQ')
BODY = Struct('>256I')


def pins():
    return dict(plan=digest(HERE/'PLAN211B.md'), script=digest(Path(__file__)),
                capture=c.pins(), seal=SEAL, size=SIZE)


def load():
    check(digest(HERE/'sealed211.json')==SEAL)
    doc = p.c.read('sealed211')
    check(doc['pins']==c.pins())
    table = {Window(m,tuple(map(tuple,steps)),s):Support(*row)
             for (m,steps,s),row in doc['table']}
    check(len(table)==len(doc['table'])==683)
    return table,doc['jobs']


def producer(pipe, response):
    with pipe,response:
        db = sqlite3.connect(':memory:')
        try:
            db.execute('create table numbers(i integer primary key)')
            db.executemany('insert into numbers values (?)',((i,) for i in range(1,COUNT+SIZE)))
            db.commit()
            pipe.send('ready')
            while True:
                spec = pipe.recv()
                if spec is None:
                    return
                began = now()
                j,g,a,offset,n,start = spec
                check(0<=offset<offset+n<=COUNT and start<=began)
                body = bytearray()
                for r in range(offset,offset+n):
                    values = db.execute('select i from numbers where i>? and i<=? order by i',
                                        (r,r+SIZE))
                    body.extend(BODY.pack(*(x for x, in values)))
                made = now()
                response.send_bytes(HEAD.pack(*spec,began,made))
                response.send_bytes(body)
        finally:
            db.close()


def binding(record,j,g,a,offset,n):
    if len(record)!=HEAD.size:
        raise ValueError('bad header')
    values = HEAD.unpack(record)
    check(values[:5]==(j,g,a,offset,n) and 0<values[5]<=values[6]<=values[7])
    return values[5:]


def verify_data(body,targets):
    check(len(body)==len(targets)*BODY.size)
    for k,target in enumerate(targets):
        target[0] += 1
        target[1] += sum(BODY.unpack_from(body,k*BODY.size))


def reader(pipe, source, inbox):
    with pipe,source,inbox:
        pipe.send('ready')
        j = 0
        while True:
            schedule = pipe.recv()
            if schedule is None:
                return
            job,ns = schedule
            check(job==j and all(0<n<=4096 for n in ns))
            ledger = {k:[[0,0] for _ in range(64)] for k in ARMS}
            offset = 0
            pipe.send(job)
            for g,n in enumerate(ns):
                for arm in ORDERS[(job+g)%6]:
                    a = ARMS.index(arm)
                    start,began,made = binding(source.recv_bytes(HEAD.size),job,g,a,offset,n)
                    ready = now()
                    measured = arm!='control'
                    available = measured and inbox.poll(0)
                    packet = inbox.recv_bytes(4112) if available else None
                    masks = t.accept(packet,job,g,offset) if available else None
                    check(not available or len(masks)==n)
                    sampled = now()
                    accepted = bool(available and sampled-start<LIMIT)
                    used = masks if accepted else bytes([ALL])*n
                    targets = [ledger[arm][k] for k in used]
                    chosen = now()
                    before_read = now()
                    body = source.recv_bytes(n*BODY.size)
                    first_use = now()
                    verify_data(body,targets)
                    end = now()
                    if measured and not available:
                        # Alignment only. The decision and first use are immutable by now.
                        check(inbox.poll(20))
                        packet = inbox.recv_bytes(4112)
                        check(len(t.accept(packet,job,g,offset))==n)
                    check(not accepted or chosen-start<LIMIT)
                    pipe.send((start,began,made,ready,sampled,chosen,before_read,first_use,end,
                               int(available),used,packet))
                offset += n
            pipe.send({arm:{str(i):row for i,row in enumerate(buckets) if row[0]}
                       for arm,buckets in ledger.items()})
            j += 1


def trial(models,table,data,lost,job,work,control,forecast,expected):
    raw,groups,times,receipts = data
    streams = {'baseline':new_feed(models,lost,'pair'),
               'conditional':c.feed(models,table,lost,'pair')}
    control.send((job,[len(batch) for _,batch in groups]))
    check(control.poll(30) and control.recv()==job)
    applied = defaultdict(bytearray)
    emitted = defaultdict(bytearray)
    trace = []
    for g,(at,batch) in enumerate(groups):
        tick = at+10
        idx = batch[0][0]
        row = []
        for arm in ORDERS[(job+g)%6]:
            a = ARMS.index(arm)
            packet = None
            start = now()
            work.send((job,g,a,idx,len(batch),start))
            sent_job = now()
            if arm!='control':
                f = streams[arm]
                out = f.estimate(tick,times[idx],batch)
                masks = bytes(z[2] for z in out)
                packet = t.encode(job,g,idx,masks)
                released = now()
                forecast.send_bytes(packet)
                sent = now()
                f.finish(tick,batch,raw,receipts)
                finished = now()
                emitted[arm].extend(masks)
            else:
                released = sent = finished = sent_job
            check(control.poll(20))
            actual,began,made,ready,sampled,chosen,read,use,end,available,used,echo = control.recv()
            check(actual==start and echo==packet and start<=began<=made<=ready<=sampled
                  <=chosen<=read<=use<=end<=now())
            check(not available or arm!='control' and released<=sampled)
            check(used==(masks if available and sampled-start<LIMIT else bytes([ALL])*len(batch)))
            applied[arm].extend(used)
            row.extend([x-start for x in (sent_job,released,sent,finished,began,made,ready,
                                          sampled,chosen,read,use,end)])
            row.append(available)
        trace.append(row)
    check(control.poll(20))
    sealed = {arm:v.m.p.coded(x) for arm,x in emitted.items()}
    check(sealed==dict(baseline=expected[0],conditional=expected[3]))
    return dict(emitted=sealed, applied={k:v.m.p.coded(x) for k,x in applied.items()},
                ledger=control.recv(), trace=t.coded(trace))


def capture(root):
    stamp = pins()
    table,locked = load()
    models = p.build()
    ctx = t.get_context('spawn')
    work,server = ctx.Pipe()
    control,client = ctx.Pipe()
    source,response = ctx.Pipe(duplex=False)
    inbox,forecast = ctx.Pipe(duplex=False)
    workers = [ctx.Process(target=producer,args=(server,response)),
               ctx.Process(target=reader,args=(client,source,inbox))]
    for worker in workers:
        worker.start()
    for channel in (client,server,source,response,inbox):
        channel.close()
    records = {}
    try:
        for pipe in (work,control):
            check(pipe.poll(30) and pipe.recv()=='ready')
        for i,rec in enumerate(ARCH.m.source(root)):
            data = p.source(rec)
            for mode in v.MODES:
                lost = tuple(ARCH.m.losses(len(data[0]),mode,i))
                key = f'r08b/{mode}/{i}/pair'
                records[key] = trial(models,table,data,lost,len(records),work,control,
                                     forecast,locked[key])
            print(i+1,flush=True)
        work.send(None)
        control.send(None)
    finally:
        for channel in (work,control,forecast):
            channel.close()
        for worker in workers:
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join()
    check(all(w.exitcode==0 for w in workers) and len(records)==24 and pins()==stamp)
    return dict(pins=stamp,records=records,sqlite=sqlite3.sqlite_version)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'live211b.json').exists())
    t.save('live211b',capture(Path(sys.argv[1])),sys.argv[2:])
