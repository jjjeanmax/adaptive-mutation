"""Interleaved local receiver timing. Never act upon a forecast."""
from collections import defaultdict
from itertools import permutations
from pathlib import Path
import sqlite3
import sys

import live211b as m
from live211b import (p, t, v, digest, check, HERE, ALL, LIMIT, SIZE, now, new_feed)
from phase_request_shared_delivery import GroupDelivery

ARMS = ('control','pipe','shared')
ORDERS = tuple(permutations(ARMS))


def pins():
    paths = (Path(__file__),HERE/'PLAN213B.md',p.LAB/'phase_request_shared_delivery.py',
             HERE/'capture209.py',HERE/'stream206.py')
    return dict(parent=m.pins(),**{f.name:digest(f) for f in paths})


def read_and_apply(source,n,targets):
    body = source.recv_bytes(n*m.BODY.size)
    first_use = now()
    m.verify_data(body,targets)
    return first_use,now()


def reader(pipe, source, inbox, delivery):
    with pipe,source,inbox:
        pipe.send('ready')
        j = 0
        while True:
            msg = pipe.recv()
            if msg is None:
                return
            job,ns = msg
            check(job==j and all(0<n<=4096 for n in ns))
            ledger = {k:[[0,0] for _ in range(64)] for k in ARMS}
            offset = 0
            pipe.send(job)
            for g,n in enumerate(ns):
                for arm in ORDERS[(job+g)%6]:
                    a = ARMS.index(arm)
                    start,began,made = m.binding(source.recv_bytes(m.HEAD.size),job,g,a,offset,n)
                    ready = now()
                    if arm=='shared':
                        packet = delivery.probe(job,g,offset,n)
                    else:
                        packet = inbox.recv_bytes(4112) if arm=='pipe' and inbox.poll(0) else None
                    available = packet is not None
                    masks = t.accept(packet,job,g,offset) if available else None
                    check(not available or len(masks)==n)
                    sampled = now()
                    accepted = bool(available and sampled-start<LIMIT)
                    used = masks if accepted else bytes([ALL])*n
                    targets = [ledger[arm][k] for k in used]
                    chosen = now()
                    before_read = now()
                    first_use,end = read_and_apply(source,n,targets)
                    if arm=='pipe' and not available:
                        check(inbox.poll(20))
                        packet = inbox.recv_bytes(4112)
                        check(len(t.accept(packet,job,g,offset))==n)
                    check(not accepted or chosen-start<LIMIT)
                    pipe.send((start,began,made,ready,sampled,chosen,before_read,first_use,end,
                               int(available),int(accepted),used,packet))
                offset += n
            pipe.send({arm:{str(i):row for i,row in enumerate(buckets) if row[0]}
                       for arm,buckets in ledger.items()})
            j += 1


def trial(models,data,lost,job,work,control,channels,expected):
    raw,groups,times,receipts = data
    streams = {arm:new_feed(models,lost,'pair') for arm in ARMS[1:]}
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
                if arm=='shared':
                    channels[arm].publish(packet)
                else:
                    channels[arm].send_bytes(packet)
                sent = now()
                f.finish(tick,batch,raw,receipts)
                finished = now()
                emitted[arm].extend(masks)
            else:
                released = sent = finished = sent_job
            check(control.poll(25))
            (actual,began,made,ready,sampled,chosen,read,use,end,available,accepted,
             used,echo) = control.recv()
            check(actual==start and start<=began<=made<=ready<=sampled
                  <=chosen<=read<=use<=end<=now())
            check(not available or arm!='control' and released<=sampled)
            check(used==(masks if accepted else bytes([ALL])*len(batch)))
            if arm=='shared':
                check(echo==(packet if available else None))
                check(channels[arm].audit(job,g,idx,len(batch))==packet)
            else:
                check(echo==packet)
            applied[arm].extend(used)
            row.extend([x-start for x in (sent_job,released,sent,finished,began,made,ready,
                                          sampled,chosen,read,use,end)])
            row.extend((available,accepted))
        trace.append(row)
    check(control.poll(20))
    sealed = {arm:v.m.p.coded(x) for arm,x in emitted.items()}
    check(sealed==dict(pipe=expected,shared=expected))
    return dict(emitted=sealed, applied={k:v.m.p.coded(x) for k,x in applied.items()},
                ledger=control.recv(), trace=t.coded(trace))


def capture(root):
    stamp = pins()
    _,locked = m.load()
    models = p.build()
    ctx = t.get_context('spawn')
    work,server = ctx.Pipe()
    control,client = ctx.Pipe()
    source,response = ctx.Pipe(duplex=False)
    inbox,forecast = ctx.Pipe(duplex=False)
    sizes = [tuple(len(batch) for _,batch in p.source(rec)[1])
             for rec in m.ARCH.m.source(root) for _ in v.MODES]
    delivery = GroupDelivery(ctx,sizes)
    workers = [ctx.Process(target=m.producer,args=(server,response)),
               ctx.Process(target=reader,args=(client,source,inbox,delivery))]
    for worker in workers:
        worker.start()
    for channel in (client,server,source,response,inbox):
        channel.close()
    records = {}
    try:
        for pipe in (work,control):
            check(pipe.poll(30) and pipe.recv()=='ready')
        for i,rec in enumerate(m.ARCH.m.source(root)):
            data = p.source(rec)
            for mode in v.MODES:
                lost = tuple(m.ARCH.m.losses(len(data[0]),mode,i))
                key = f'r08b/{mode}/{i}/pair'
                records[key] = trial(models,data,lost,len(records),work,control,
                                     dict(pipe=forecast,shared=delivery),locked[key][0])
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
    check(sys.argv[2:]==['--write'] and not (HERE/'live213b.json').exists())
    t.save('live213b',capture(Path(sys.argv[1])),sys.argv[2:])
