"""One attempt to apply the forecast during work. No waiting in the task."""
from array import array
from base64 import b64encode,b64decode
import json
import multiprocessing as mp
from pathlib import Path
import struct
import sys
from time import perf_counter_ns as now
import zlib

import live265 as fast
import live265b as prev
from live264 import (a, t, HERE, check, clock_info, control, observations, MODES, SIZES,
                     DecisionCounter, WORK, RESULT, MESSAGE, LIMIT)
from phase_request_operation_slot import OperationSlot

DEST = HERE/'records265c.zb64'
LAST = 'ae0b90f66deb35eb4b97aa68c154e3ba21e2ff9bb3d785a37c8ae9f592ef9526'
LOG = struct.Struct('<14Q4B')


def pins():
    paths = (Path(__file__),HERE/'PLAN265C.md',Path(prev.__file__),prev.DEST,
             a.LAB/'phase_request_operation_slot.py')
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def worker(work,result,slot):
    with work,result:
        serial = 0
        work.send(clock_info())
        while True:
            config = work.recv()
            if config is None:
                return
            size,n = config
            data = array('I',range(1,size//4+1))
            check(len(data)*data.itemsize==size)
            # Same integers in order. Never construct slices during a task.
            prefix,suffix = data[:128],data[128:]
            counter = DecisionCounter(serial)
            work.send(True)
            for pos in range(1,abs(n)+1):
                packet = work.recv_bytes()
                arrived = now()
                number,token,start = WORK.unpack(packet)
                serial += 1
                check((number,token)==(serial,pos) and start<=arrived)
                if n>0:
                    value = sum(v*v for v in data)
                    ready = now()
                    result.send_bytes(RESULT.pack(number,token,start,arrived,ready,value))
                    continue
                initial = sum(v*v for v in prefix)
                probe = now()
                observation = slot.take(serial,pos,start)
                present = observation is not None
                if present:
                    issued,mask,received = observation
                else:
                    issued,mask,received = start,63,0
                chosen,use,end = counter.record(serial,pos,start,mask,issued)
                value = initial+sum(v*v for v in suffix)
                ready = now()
                if not present:
                    release,issued,mask,received = slot.receive(serial,pos)
                    check(release==start)
                result.send((number,token,start,arrived,probe,received,use,end,ready,
                             value,issued,mask,chosen,present))
            if n<0:
                result.send(counter.totals)


def measure(work,result,slot,size,n,serial,stream,observer):
    work.send((size,-n))
    check(work.recv() is True)
    k = size//4
    expected = k*(k+1)*(2*k+1)//6
    tickets = {}
    local = DecisionCounter(serial)
    rows = []
    for pos,(at,q,receipts,notice,change,batch) in enumerate(stream,1):
        serial += 1
        start = now()
        work.send_bytes(WORK.pack(serial,pos,start))
        mask = observer.continuation(at,q,receipts,notice=notice,change=change,
                    proof=tickets.get(q.before),notes=batch).joint
        issued = now()
        here,applied,end = local.record(serial,pos,start,mask,issued)
        slot.send_bytes(MESSAGE.pack(serial,pos,start,issued,mask))
        published = now()
        check(result.poll(12))
        number,token,release,arrived,probe,received,use,done,ready,value,sent,echo,chosen,hit = result.recv()
        back = now()
        check((number,token,release,value,sent,echo)==(serial,pos,start,expected,issued,mask))
        times = (arrived,probe,ready,issued,applied,end,published,received,use,done,back)
        rows.append((pos,*(x-start for x in times),mask,here,chosen,int(hit)))
        outcome,witness,length = next(stream)
        proof = observer.close(outcome,witness,size=length,access_source=witness is not None)
        check(not observer.broken)
        if q.before!=outcome.after:
            tickets.pop(q.before,None)
            tickets[outcome.after] = proof
    check(len(rows)==n and result.poll(10))
    for idx,actual in ((-3,local.totals),(-2,result.recv())):
        check(actual==tuple(sum(row[idx]==m for row in rows) for m in range(64)))
    return rows,serial


def unpack(entry):
    n,digest,encoded = entry
    data = b64decode(encoded,validate=True)
    check(n>0 and len(data)==n*LOG.size and digest==a.pin(data))
    for j,row in enumerate(LOG.iter_unpack(data),1):
        l,r,pos,arrive,probe,ready,issue,apply,end,sent,received,use,done,back,mask,here,chosen,hit = row
        check(pos==j and min(l,r)>0 and 1<=mask<=63 and hit in (0,1))
        check(arrive<=probe<=use<=done<=ready<=back and issue<=apply<=end<=sent<=back)
        check(end<=received<=back and (probe<=received<=use if hit else ready<=received))
        check(here==(mask if apply<LIMIT else 63))
        check(chosen==(mask if hit and use<LIMIT else 63))
        yield row


def capture(root):
    stamp = pins()
    observer,binary = fast.implementation()
    archive = json.loads(zlib.decompress(b64decode(prev.DEST.read_bytes())))
    check(archive['binary']==binary)
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    ctx = mp.get_context('spawn')
    work,other = ctx.Pipe()
    result,answer = ctx.Pipe(duplex=False)
    slot = OperationSlot(ctx)
    child = ctx.Process(target=worker,args=(other,answer,slot))
    child.start()
    other.close()
    answer.close()
    runs = {}
    serial = 0
    try:
        info = clock_info()
        check(work.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial = control(work,result,size,n,serial)
                    rows,serial = measure(work,result,slot,size,n,serial,
                                          observations(rec,i,mode),observer(tree,rules))
                    after,serial = control(work,result,size,n,serial)
                    data = b''.join(LOG.pack(l,r,*row) for l,row,r in
                                    zip(before,rows,after,strict=True))
                    key = f'{i}/{mode}/{size}'
                    runs[key] = (n,a.pin(data),b64encode(data).decode('ascii'))
                    old = prev.base.unpack(archive['runs'].pop(key))
                    check(all(x[-3]==y[-4] for x,y in zip(old,unpack(runs[key]),strict=True)))
            print(i,serial,flush=True)
        work.send(None)
    finally:
        work.close()
        result.close()
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join(5)
    check(child.exitcode==0 and len(runs)==48 and serial==73056 and not archive['runs'])
    check(pins()==stamp)
    return dict(pins=stamp,runs=runs,clock=info,python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None,binary=binary)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
