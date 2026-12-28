"""Independent passive receipt while a separate process computes a numerical total."""
from array import array
from base64 import b64encode,b64decode
import json
import multiprocessing as mp
from multiprocessing.connection import wait
from pathlib import Path
import struct
import sys
from time import perf_counter_ns as now
import zlib

import live259b as prev
from live259b import (Arrival,HERE,check,MODES,a,p,live,SIZES,WORK,MESSAGE,LOG,LIMIT,
                      clock_info,tasks)

DEST = HERE/'records259c.zb64'
RESULT = struct.Struct('<6Q')


def pins():
    paths = (Path(__file__),HERE/'PLAN259C.md',prev.DEST,HERE/'budget259.json',
             HERE/'score259b.json',HERE/'score259b.py')
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def compute(work,answer):
    with work,answer:
        serial = 0
        work.send(clock_info())
        while True:
            config = work.recv()
            if config is None:
                return
            size,n = config
            data = array('I',range(1,size//4+1))
            check(len(data)*data.itemsize==size)
            work.send(True)
            for pos in range(1,n+1):
                command = work.recv_bytes()
                arrived = now()
                ident,token,start = WORK.unpack(command)
                serial += 1
                check((ident,token)==(serial,pos) and start<=arrived)
                value = sum(v*v for v in data)
                ready = now()
                answer.send_bytes(RESULT.pack(ident,token,start,arrived,ready,value))


def receive(pipe,serial,pos):
    packet = pipe.recv_bytes()
    received = now()
    number,ref,mask,issued = MESSAGE.unpack(packet)
    check((number,ref)==(serial,pos) and 1<=mask<=63 and issued<=received)
    return mask,issued,received,now()


def consume(pipe,result):
    with pipe,result:
        serial = 0
        pipe.send(clock_info())
        while True:
            config = pipe.recv()
            if config is None:
                return
            size,n,measured = config
            k = size//4
            expected = k*(k+1)*(2*k+1)//6
            totals = [0]*64
            pipe.send(True)
            for pos in range(1,n+1):
                serial += 1
                mask,issued,received,valid = 63,0,0,0
                # A ready work result takes priority. Never wait for a forecast
                # after consuming a result except to drain the late audit copy.
                offered = measured and result not in wait([result,pipe]) and not result.poll(0)
                if offered:
                    mask,issued,received,valid = receive(pipe,serial,pos)
                ident,token,start,arrived,ready,value = RESULT.unpack(result.recv_bytes())
                check((ident,token)==(serial,pos) and value==expected)
                use = now()
                chosen = mask if use-start<LIMIT else 63
                totals[chosen] += value
                end = now()
                if measured and not offered:
                    mask,issued,received,valid = receive(pipe,serial,pos)
                pipe.send((serial,token,arrived,ready,received,valid,use,end,
                           mask,chosen,int(offered),issued))
            pipe.send(totals)


def run(work,pipe,events,model,size,serial,measured):
    work.send((size,len(events)))
    check(work.recv() is True)
    pipe.send((size,len(events),measured))
    check(pipe.recv() is True)
    observer = Arrival(model)
    proofs = {}
    totals = [0]*64
    k = size//4
    rows = []
    for pos,(head,tail,token) in enumerate(events):
        at,call,receipts,note,change = head
        serial += 1
        start = now()
        work.send_bytes(WORK.pack(serial,token,start))
        if measured:
            estimate = observer.begin(at,call,receipts,notice=note,change=change,
                                      proof=proofs.get(call.before))
            issued = now()
            pipe.send_bytes(MESSAGE.pack(serial,token,estimate.current,issued))
        msg = pipe.recv()
        back = now()
        ident,binding,arrived,ready,received,valid,use,end,mask,chosen,offered,sent = msg
        check((ident,binding)==(serial,token) and start<=arrived<=ready<=use<=end<=back)
        if measured:
            check(not observer.broken and estimate.current==mask and issued==sent)
            check(start<=sent<=received<=valid<=back and (valid<=use if offered else end<=received))
            result,witness = tail
            proof = observer.close(result,witness)
            check(not observer.broken)
            proofs.pop(call.before,None)
            if proof is not None:
                proofs[result.after] = proof
        totals[chosen] += k*(k+1)*(2*k+1)//6
        if measured:
            rows.append((arrived-start,ready-start,issued-start,received-start,valid-start,
                         use-start,end-start,back-start,mask,chosen,offered))
        else:
            rows.append(use-start)
    check(pipe.recv()==totals)
    return rows,serial


def capture(root):
    stamp = pins()
    tree = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    context = mp.get_context('spawn')
    work,worker = context.Pipe()
    pipe,other = context.Pipe()
    result,answer = context.Pipe(duplex=False)
    children = [context.Process(target=compute,args=(worker,answer)),
                context.Process(target=consume,args=(other,result))]
    for child in children:
        child.start()
    for channel in (worker,answer,other,result):
        channel.close()
    serial = 0
    runs = {}
    try:
        info = clock_info()
        check(work.recv()==info and pipe.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in MODES:
                events = tasks(rec,i,mode)
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial = run(work,pipe,events,tree,size,serial,False)
                    rows,serial = run(work,pipe,events,tree,size,serial,True)
                    after,serial = run(work,pipe,events,tree,size,serial,False)
                    raw = bytearray()
                    for j,(left,obs,right) in enumerate(zip(before,rows,after,strict=True)):
                        raw.extend(LOG.pack(j+1,left,right,*obs))
                    runs[f'{i}/{mode}/{size}'] = (len(rows),a.pin(raw),b64encode(raw).decode('ascii'))
            print(i,serial,flush=True)
        work.send(None)
        pipe.send(None)
    finally:
        work.close()
        pipe.close()
        for child in children:
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join(5)
    check(all(c.exitcode==0 for c in children) and serial==73056 and stamp==pins() and len(runs)==48)
    return dict(pins=stamp,clock=info,python=list(sys.version_info[:3]),runs=runs,
                corporate=None,original_delivery=None)


def unpack(entry):
    count,digest,encoded = entry
    data = b64decode(encoded,validate=True)
    check(len(data)==count*LOG.size and digest==a.pin(data))
    for j,row in enumerate(LOG.iter_unpack(data)):
        token,left,right,arrived,ready,issued,received,valid,use,end,back,mask,chosen,offered = row
        check(token==j+1 and 0<=arrived<=ready<=use<=end<=back and 0<=issued<=received<=valid<=back)
        check(1<=mask<=63 and offered in (0,1))
        check((received<=valid<=use if offered else end<=received))
        check(chosen==(mask if offered and use<LIMIT else 63))
        yield row


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    check(sum(1 for entry in archive['runs'].values() for _ in unpack(entry))==24352)
    payload = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(payload,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
