"""Issue work by a separate slot. Observe on arrival and during the numerical job."""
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
import live265d as prev
from time import process_time_ns as cpu
from phase_request_work_dispatch import WorkDispatch
from phase_request_during_work import DuringWork
from live264 import (a, t, HERE, check, clock_info, control, observations, MODES, SIZES,
                     DecisionCounter, WORK, RESULT, MESSAGE, LIMIT)
from phase_request_operation_slot import OperationSlot

DEST = HERE/'records266c.zb64'
LAST = '1901f4e2f459c88e960b796e79d9563c0c532762744656906bb122e90c4fc4a4'
LOG = struct.Struct('<19Q4B')


def pins():
    paths = (Path(__file__),HERE/'PLAN266C.md',Path(prev.__file__),prev.DEST,
             a.LAB/'phase_request_work_dispatch.py')
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def worker(work,result,slot,dispatch):
    with work,result:
        serial = 0
        work.send(clock_info())
        while True:
            config = work.recv()
            if config is None:
                return
            raw_size,n = config
            size = abs(raw_size)
            data = array('I',range(1,size//4+1))
            check(len(data)*data.itemsize==size)
            # Same integers in order. Never construct slices during a task.
            blocks = [data[i:i+128] for i in range(0,len(data),128)]
            check(len(blocks)*128==len(data) and all(len(b)==128 for b in blocks))
            counter = DecisionCounter(serial)
            work.send(True)
            begin,spent0 = now(),cpu()
            for pos in range(1,abs(n)+1):
                serial += 1
                number,token = serial,pos
                start,arrived = dispatch.receive(serial,pos)
                if n>0 and raw_size>0:
                    value = sum(v*v for v in data)
                    ready = now()
                    result.send_bytes(RESULT.pack(number,token,start,arrived,ready,value))
                    continue
                observe = DuringWork(slot,counter) if n<0 else None
                if observe is not None:
                    observe.observe(serial,pos,start,False)
                value = count = 0
                for j,block in enumerate(blocks):
                    value += sum(v*v for v in block)
                    count += len(block)
                    if observe is not None and observe.applied is None and j+1<len(blocks):
                        observe.observe(serial,pos,start,j+2==len(blocks))
                ready = now()
                check(count*4==size)
                if n>0:
                    result.send_bytes(RESULT.pack(number,token,start,arrived,ready,value))
                    continue
                probe,received,use,end,issued,mask,chosen,present = observe.applied
                if not present:
                    release,issued,mask,received = slot.receive(serial,pos)
                    check(release==start)
                result.send((number,token,start,arrived,probe,received,use,end,ready,
                             value,issued,mask,chosen,present,observe.attempts,observe.spent,count))
            if n<0:
                result.send(counter.totals)
            work.send((cpu()-spent0,now()-begin))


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
        number,token,release,arrived,probe,received,use,done,ready,value,sent,echo,chosen,hit,attempts,spent,count = result.recv()
        back = now()
        check((number,token,release,value,sent,echo)==(serial,pos,start,expected,issued,mask))
        check(1<=attempts<=size//512 and count*4==size)
        times = (arrived,probe,ready,issued,applied,end,published,received,use,done,back)
        rows.append((pos,*(x-start for x in times),attempts,spent,count,mask,here,chosen,int(hit)))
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
        a1,a2,l,r,pos,arrive,probe,ready,issue,apply,end,sent,received,use,done,back,attempts,spent,count,mask,here,chosen,hit = row
        check(min(a1,a2)>0 and 1<=attempts<=count//128 and spent<=ready-arrive and (hit or attempts==count//128))
        check(pos==j and min(l,r)>0 and 1<=mask<=63 and hit in (0,1))
        check(arrive<=probe<=use<=done<=ready<=back and issue<=apply<=end<=sent<=back)
        check(end<=received<=back and (probe<=received<=use if hit else ready<=received))
        check(here==(mask if apply<LIMIT else 63))
        check(chosen==(mask if hit and use<LIMIT else 63))
        yield row


def blocks(work,result,size,n,serial):
    from live264 import finish
    work.send((-size,n))
    check(work.recv() is True)
    k = size//4
    expected = k*(k+1)*(2*k+1)//6
    out = []
    for pos in range(1,n+1):
        serial += 1
        start = now()
        work.send_bytes(WORK.pack(serial,pos,start))
        out.append(finish(result,serial,pos,start,expected)[1])
    return out,serial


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
    # Only the parent sends control messages to the worker through this end.
    dispatch = WorkDispatch(ctx,None)
    child = ctx.Process(target=worker,args=(other,answer,slot,dispatch))
    child.start()
    dispatch.control = work
    work = dispatch
    other.close()
    answer.close()
    runs,usage = {},{}
    serial = 0
    try:
        info = clock_info()
        check(work.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial = control(work,result,size,n,serial)
                    u1 = work.recv()
                    before2,serial = blocks(work,result,size,n,serial)
                    u2 = work.recv()
                    rows,serial = measure(work,result,slot,size,n,serial,
                                          observations(rec,i,mode),observer(tree,rules))
                    u3 = work.recv()
                    after2,serial = blocks(work,result,size,n,serial)
                    u4 = work.recv()
                    after,serial = control(work,result,size,n,serial)
                    data = b''.join(LOG.pack(l,r,u,v,*row) for l,u,row,v,r in
                                    zip(before,before2,rows,after2,after,strict=True))
                    key = f'{i}/{mode}/{size}'
                    usage[key] = (u1,u2,u3,u4,work.recv())
                    runs[key] = (n,a.pin(data),b64encode(data).decode('ascii'))
                    old = prev.unpack(archive['runs'].pop(key))
                    check(all(x[-4]==y[-4] for x,y in zip(old,unpack(runs[key]),strict=True)))
            print(i,serial,flush=True)
        work.send(None)
    finally:
        work.close()
        result.close()
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join(5)
    check(child.exitcode==0 and len(runs)==48 and serial==121760 and not archive['runs'])
    check(pins()==stamp)
    return dict(pins=stamp,runs=runs,usage=usage,clock=info,python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None,binary=binary)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
