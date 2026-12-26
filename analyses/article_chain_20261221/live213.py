"""Interleaved local receiver timing. Never act upon a forecast."""
from collections import defaultdict
from itertools import permutations
from pathlib import Path
from queue import Queue
from threading import Thread
import sqlite3
import sys

import live211b as m
from live211b import (p, t, v, digest, check, HERE, ALL, LIMIT, SIZE, now, new_feed)
from phase_request_receiver_slot import ReceiverSlot, Group

ARMS = ('control','pipe','parallel')
ORDERS = tuple(permutations(ARMS))


def pins():
    paths = (Path(__file__),HERE/'PLAN213.md',p.LAB/'phase_request_receiver_slot.py',
             HERE/'capture209.py',HERE/'stream206.py')
    return dict(parent=m.pins(),**{f.name:digest(f) for f in paths})


def selections(inbox,slots,queue):
    """The schedule is supplied independently, before the observation stream."""
    try:
        for slot in slots:
            key = slot.expected
            packet = inbox.recv_bytes(4112)
            masks = t.accept(packet,key.stream,key.group,key.offset)
            record = slot.publish(key,masks)
            queue.put((record,packet))
    except Exception as exc:
        queue.put(exc)


def schedule(job,ns,buckets):
    result = []
    offset = 0
    for g,n in enumerate(ns):
        result.append(ReceiverSlot(Group(job,g,offset,n),buckets))
        offset += n
    return result


def reader(pipe, source, inbox, early):
    with pipe,source,inbox,early:
        pipe.send('ready')
        j = 0
        while True:
            msg = pipe.recv()
            if msg is None:
                return
            job,ns = msg
            check(job==j and all(0<n<=4096 for n in ns))
            ledger = {k:[[0,0] for _ in range(64)] for k in ARMS}
            slots = schedule(job,ns,ledger['parallel'])
            completed = Queue()
            worker = Thread(target=selections,args=(early,slots,completed),daemon=True)
            worker.start()
            offset = 0
            pipe.send(job)
            for g,n in enumerate(ns):
                for arm in ORDERS[(job+g)%6]:
                    a = ARMS.index(arm)
                    slot = slots[g]
                    packet = None
                    record = None
                    start,began,made = m.binding(source.recv_bytes(m.HEAD.size),job,g,a,offset,n)
                    ready = now()
                    if arm=='parallel':
                        record = slot.consume(Group(job,g,offset,n),start)
                        available = record is not None
                        sampled = now()
                        accepted = bool(available and sampled-start<LIMIT)
                        used = record.masks if accepted else bytes([ALL])*n
                        targets = record.targets if accepted else [ledger[arm][ALL]]*n
                    else:
                        available = arm=='pipe' and inbox.poll(0)
                        packet = inbox.recv_bytes(4112) if available else None
                        masks = t.accept(packet,job,g,offset) if available else None
                        check(not available or len(masks)==n)
                        sampled = now()
                        accepted = bool(available and sampled-start<LIMIT)
                        used = masks if accepted else bytes([ALL])*n
                        targets = [ledger[arm][k] for k in used]
                    chosen = now()
                    before_read = now()
                    body = source.recv_bytes(n*m.BODY.size)
                    first_use = now()
                    m.verify_data(body,targets)
                    end = now()
                    # Diagnostic retrieval only after routing, reading and accumulation.
                    prepared = chosen if accepted else None
                    if arm=='parallel':
                        result = completed.get(timeout=20)
                        if isinstance(result,Exception):
                            raise result
                        produced,packet = result
                        prepared = produced.prepared
                        check(not available or record is produced)
                    elif arm=='pipe' and not available:
                        check(inbox.poll(20))
                        packet = inbox.recv_bytes(4112)
                        check(len(t.accept(packet,job,g,offset))==n)
                    check(not accepted or chosen-start<LIMIT)
                    pipe.send((start,began,made,ready,sampled,chosen,before_read,first_use,end,
                               int(available),int(accepted),used,packet,prepared))
                offset += n
            worker.join(10)
            check(not worker.is_alive() and completed.empty())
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
                channels[arm].send_bytes(packet)
                sent = now()
                f.finish(tick,batch,raw,receipts)
                finished = now()
                emitted[arm].extend(masks)
            else:
                released = sent = finished = sent_job
            check(control.poll(25))
            (actual,began,made,ready,sampled,chosen,read,use,end,available,accepted,
             used,echo,prepared) = control.recv()
            check(actual==start and echo==packet and start<=began<=made<=ready<=sampled
                  <=chosen<=read<=use<=end<=now())
            check(not available or arm!='control' and released<=sampled)
            check(used==(masks if accepted else bytes([ALL])*len(batch)))
            if arm=='parallel':
                check(released<=prepared and (not available or prepared<=sampled))
            applied[arm].extend(used)
            row.extend([x-start for x in (sent_job,released,sent,finished,began,made,ready,
                                          sampled,chosen,read,use,end)])
            row.extend((available,accepted,-1 if prepared is None else prepared-start))
        trace.append(row)
    check(control.poll(20))
    sealed = {arm:v.m.p.coded(x) for arm,x in emitted.items()}
    check(sealed==dict(pipe=expected,parallel=expected))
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
    early,preselect = ctx.Pipe(duplex=False)
    workers = [ctx.Process(target=m.producer,args=(server,response)),
               ctx.Process(target=reader,args=(client,source,inbox,early))]
    for worker in workers:
        worker.start()
    for channel in (client,server,source,response,inbox,early):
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
                                     dict(pipe=forecast,parallel=preselect),locked[key][0])
            print(i+1,flush=True)
        work.send(None)
        control.send(None)
    finally:
        for channel in (work,control,forecast,preselect):
            channel.close()
        for worker in workers:
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join()
    check(all(w.exitcode==0 for w in workers) and len(records)==24 and pins()==stamp)
    return dict(pins=stamp,records=records,sqlite=sqlite3.sqlite_version)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'live213.json').exists())
    t.save('live213',capture(Path(sys.argv[1])),sys.argv[2:])
