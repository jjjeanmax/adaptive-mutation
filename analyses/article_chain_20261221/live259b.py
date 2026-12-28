"""Two local processes. One anonymous work item at a time, no network traffic."""
from array import array
from base64 import b64encode,b64decode
import json
import multiprocessing as mp
from pathlib import Path
import struct
import sys
import time
from time import perf_counter_ns as now
import zlib

import capture259 as live
from capture259 import Arrival, HERE, check, MODES, a, p

DEST = HERE/'records259b.zb64'
SIZES = (4096,65536)
WORK = struct.Struct('<QQQ')
MESSAGE = struct.Struct('<QQBQ')
LOG = struct.Struct('<11QBBB')
LIMIT = 250_000_000


def pins():
    paths = (Path(__file__),HERE/'PLAN259B.md',live.DEST,HERE/'score259.json')
    return live.pins() | {f.name:a.c.digest(f) for f in paths}


def clock_info():
    info = time.get_clock_info('perf_counter')
    check(info.monotonic and not info.adjustable)
    return info.implementation,info.resolution


def worker(pipe):
    # This process receives only run size, row handles, times and predicted sets.
    with pipe:
        serial = 0
        pipe.send(clock_info())
        while True:
            config = pipe.recv()
            if config is None:
                return
            size,n,measured = config
            data = array('I',range(1,size//4+1))
            length = len(data)
            expected = length*(length+1)*(2*length+1)//6
            check(data.itemsize==4 and length*4==size)
            totals = [0]*64
            pipe.send(True)
            for _ in range(n):
                command = pipe.recv_bytes()
                arrived = now()
                ident,token,start = WORK.unpack(command)
                serial += 1
                check(ident==serial and token>0 and start<=arrived)
                value = sum(v*v for v in data)
                ready = now()
                offered = measured and pipe.poll(0)
                mask = 63
                received = valid = 0
                if offered:
                    body = pipe.recv_bytes()
                    received = now()
                    number,ref,mask,issued = MESSAGE.unpack(body)
                    check((number,ref)==(ident,token) and 1<=mask<=63 and start<=issued<=received)
                    valid = now()
                use = now()
                chosen = mask if use-start<LIMIT else 63
                totals[chosen] += value
                end = now()
                # Late messages are drained for the audit only.
                if measured and not offered:
                    body = pipe.recv_bytes()
                    received = now()
                    number,ref,mask,issued = MESSAGE.unpack(body)
                    check((number,ref)==(ident,token) and 1<=mask<=63 and start<=issued<=received)
                    valid = now()
                check(value==expected)
                pipe.send((serial,token,arrived,ready,received,valid,use,end,
                           mask,chosen,int(offered),issued if measured else 0))
            pipe.send(totals)


def run(pipe,events,model,size,serial,measured):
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
        pipe.send_bytes(WORK.pack(serial,token,start))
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
            check(sent<=received<=valid<=back and (valid<=use if offered else end<=received))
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


def tasks(rec,i,mode):
    stream = live.inputs(rec,i,mode)
    seen = set()
    jobs = []
    for head in stream:
        tail = next(stream)
        call = head[1]
        check(call.token not in seen and tail[0].token==call.token)
        seen.add(call.token)
        # One registered opaque handle, unique within this passage.
        jobs.append((head,tail,len(jobs)+1))
    return jobs


def capture(root):
    stamp = pins()
    tree = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    context = mp.get_context('spawn')
    pipe,other = context.Pipe()
    child = context.Process(target=worker,args=(other,))
    child.start()
    other.close()
    serial = 0
    runs = {}
    try:
        info = clock_info()
        check(pipe.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in MODES:
                events = tasks(rec,i,mode)
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial = run(pipe,events,tree,size,serial,False)
                    rows,serial = run(pipe,events,tree,size,serial,True)
                    after,serial = run(pipe,events,tree,size,serial,False)
                    raw = bytearray()
                    for j,(left,obs,right) in enumerate(zip(before,rows,after,strict=True)):
                        raw.extend(LOG.pack(j+1,left,right,*obs))
                    runs[f'{i}/{mode}/{size}'] = (len(rows),a.pin(raw),b64encode(raw).decode('ascii'))
            print(i,serial,flush=True)
        pipe.send(None)
    finally:
        pipe.close()
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join(5)
    check(child.exitcode==0 and serial==73056 and stamp==pins() and len(runs)==48)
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
        check((ready<=received<=valid<=use if offered else end<=received))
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
