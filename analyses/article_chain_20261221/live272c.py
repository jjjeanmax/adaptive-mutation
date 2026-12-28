"""Passive numerical work and a separate counter with two task-bound witnesses."""
from array import array
from base64 import b64encode, b64decode
import json
import multiprocessing as mp
from pathlib import Path
from struct import Struct
import sys
from time import perf_counter_ns as now, process_time_ns as cpu
import zlib

import live272b as prev
from live272b import (fast, ReportSlot, a, t, HERE, check, clock_info, observations,
                      MODES, SIZES, delivery, ReturnSlot, TimedDispatch, packed)
from live270d import parts, DecisionCounter
from phase_request_decision_counter import LIMIT, ALL

DEST = HERE/'records272c.zb64'
LAST = '21a7c013542b2b6589dcbffd83e56ee333c9849ee4b9d0faabd5f7b1f10c9005'
# before, after, before_blocks, after_blocks, pos, arrival, progress, ready,
# issued, published, progress_read, received, test, use, done, end_read, back,
# mask, chosen, ended
LOG = Struct('<17Q3B')
CONTROL = Struct('<13Q3B')


def pins():
    paths = (Path(__file__), HERE/'PLAN272C.md', Path(prev.__file__), prev.DEST)
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def worker(work,result,dispatch,opened,finished):
    with work:
        serial = 0
        work.send(clock_info())
        while True:
            config = work.recv()
            if config is None:
                return
            raw_size,n = config
            size = abs(raw_size)
            data = array('I',range(1,size//4+1))
            blocks = parts(data)
            check(len(data)*data.itemsize==size and list(map(len,blocks))==
                  [32]*4+[384]+[128]*(size//512-4))
            work.send(True)
            begin,spent0 = now(),cpu()
            for pos in range(1,n+1):
                serial += 1
                start,arrived = dispatch.receive(serial,pos)
                if raw_size>0:
                    progress = now()
                    opened.publish(serial,pos,start,progress,1)
                    value = sum(v*v for v in data)
                else:
                    value = count = 0
                    for j,block in enumerate(blocks):
                        value += sum(v*v for v in block)
                        count += len(block)
                        if j==0:
                            progress = now()
                            opened.publish(serial,pos,start,progress,1)
                ready = now()
                finished.publish(serial,pos,start,ready,2)
                if raw_size<0:
                    check(count*4==size)
                fields = (serial,pos,start,arrived,progress,0,0,0,ready,value,0,0,0,0,0,0,0)
                result.send(fields,dispatch.poll_start,dispatch.fallback)
            work.send((cpu()-spent0,now()-begin))


def consume(conn,opened,finished,forecast):
    """No phase references, wall-clock deadlines from other trials or numerical result."""
    with conn:
        serial = 0
        conn.send(clock_info())
        while True:
            config = conn.recv()
            if config is None:
                return
            previous,n = config
            check(previous==serial and n>0)
            counter = DecisionCounter(serial)
            conn.send(True)
            begin,spent0 = now(),cpu()
            for pos in range(1,n+1):
                serial += 1
                start,progress,tag,seen = opened.receive(serial,pos)
                epoch,issued,mask,received = forecast.receive(serial,pos)
                check(epoch==start and tag==1)
                tested = now()
                closure = finished.take(serial,pos,start)
                ended = closure is not None
                chosen,use,done = counter.record(serial,pos,start,ALL if ended else mask,issued)
                if ended:
                    ready,tag,read = closure
                else:
                    epoch,ready,tag,read = finished.receive(serial,pos)
                    check(epoch==start)
                check(tag==2 and progress<=ready)
                conn.send((serial,pos,start,progress,ready,issued,mask,seen,received,
                           tested,use,done,read,chosen,int(ended)))
            conn.send((counter.totals,cpu()-spent0,now()-begin))


def validate(row):
    pos,arrival,progress,ready,issue,published,seen,received,test,use,done,read,back,mask,chosen,ended = row
    check(pos>0 and 1<=mask<=63 and ended in (0,1))
    check(0<=arrival<=progress<=ready<=read<=back)
    check(progress<=seen<=received<=test<=use<=done<=back)
    check(0<=issue<=published<=back and issue<=received)
    check((test<=read<=use) if ended else done<=read)
    check(chosen==(ALL if ended or use>=LIMIT else mask))


def measure(work,result,publisher,reader,size,n,serial,stream=None,observer=None):
    """Every control travels through all three processes with the same checks."""
    work.send((size,n))
    reader.send((serial,n))
    check(work.recv() is True and reader.recv() is True)
    k = abs(size)//4
    expected = k*(k+1)*(2*k+1)//6
    tickets = {}
    rows = []
    for pos in range(1,n+1):
        if stream is not None:
            at,q,receipts,notice,change,batch = next(stream)
        serial += 1
        start = now()
        work.offer(serial,pos,start)
        mask = ALL
        if stream is not None:
            mask = observer.continuation(at,q,receipts,notice=notice,change=change,
                        proof=tickets.get(q.before),notes=batch).joint
        issued = now()
        publisher.publish(serial,pos,start,issued,mask)
        published = now()
        fields,_,_ = result.receive(serial,pos,start,expected,12)
        check(reader.poll(12))
        reply = reader.recv()
        back = now()
        arrival,progress,ready = fields[3],fields[4],fields[8]
        check(reply[:7]==(serial,pos,start,progress,ready,issued,mask))
        times = (arrival,progress,ready,issued,published,*reply[7:13],back)
        row = (pos,*(x-start for x in times),mask,*reply[13:])
        validate(row)
        rows.append(row)
        if stream is not None:
            outcome,witness,length = next(stream)
            proof = observer.close(outcome,witness,size=length,access_source=witness is not None)
            check(not observer.broken)
            if q.before!=outcome.after:
                tickets.pop(q.before,None)
                tickets[outcome.after] = proof
    check(stream is None or next(stream,None) is None)
    totals,spent,elapsed = reader.recv()
    check(totals==tuple(sum(row[-2]==m for row in rows) for m in range(64)))
    return rows,serial,(work.recv(),(spent,elapsed))


def unpack(entry):
    n,digest,raw = entry
    data = b64decode(raw,validate=True)
    check(n>0 and len(data)==n*LOG.size and digest==a.pin(data))
    for j,row in enumerate(LOG.iter_unpack(data),1):
        check(row[4]==j and min(row[:4])>0)
        validate(row[4:])
        yield row

def capture(root):
    stamp = pins()
    observer,binary = fast.implementation()
    archive = json.loads(zlib.decompress(b64decode(prev.DEST.read_bytes())))
    delivery_hash = a.pin(Path(delivery().__file__).read_bytes())
    check(archive['binary']==binary and archive['delivery']==delivery_hash)
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    ctx = mp.get_context('spawn')
    work,other = ctx.Pipe()
    reader,peer = ctx.Pipe()
    result = ReturnSlot(ctx)
    forecast,opened,finished = (ReportSlot(ctx) for _ in range(3))
    dispatch = TimedDispatch(ctx,None)
    children = [ctx.Process(target=worker,args=(other,result,dispatch,opened,finished)),
                ctx.Process(target=consume,args=(peer,opened,finished,forecast))]
    for child in children:
        child.start()
    dispatch.control = work
    work = dispatch
    other.close()
    peer.close()
    runs,usage,controls = {},{},{}
    serial = 0
    try:
        publisher = delivery().Publisher(forecast)
        info = clock_info()
        check(work.recv()==info==reader.recv())
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    args = work,result,publisher,reader
                    before,serial,u1 = measure(*args,size,n,serial)
                    before2,serial,u2 = measure(*args,-size,n,serial)
                    rows,serial,u3 = measure(*args,-size,n,serial,
                                          observations(rec,i,mode),observer(tree,rules))
                    after2,serial,u4 = measure(*args,-size,n,serial)
                    after,serial,u5 = measure(*args,size,n,serial)
                    key = f'{i}/{mode}/{size}'
                    usage[key] = (u1,u2,u3,u4,u5)
                    controls[key] = [packed(n,CONTROL,row) for row in (before,after,before2,after2)]
                    runs[key] = packed(n,LOG, ((l[3],r[3],u[3],v[3],*row) for l,u,row,v,r in
                                    zip(before,before2,rows,after2,after,strict=True)))
                    old = prev.unpack(archive['runs'].pop(key))
                    for x,y in zip(old,unpack(runs[key]),strict=True):
                        check(x[-4]==y[-3])
            print(i,serial,flush=True)
        work.send(None)
        reader.send(None)
    finally:
        work.close()
        reader.close()
        for child in children:
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join(5)
    check(all(c.exitcode==0 for c in children) and len(runs)==48 and serial==121760)
    check(not archive['runs'] and pins()==stamp)
    return dict(pins=stamp,runs=runs,usage=usage,clock=info,python=list(sys.version_info[:3]),
                delivery=delivery_hash,original_delivery=None,corporate=None,binary=binary,
                controls=controls)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
