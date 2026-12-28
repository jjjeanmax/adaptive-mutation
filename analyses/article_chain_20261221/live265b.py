"""One occupied slot. Never tell the receiver when the numerical work ends."""
from base64 import b64decode, b64encode
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import process_time_ns, perf_counter_ns as now
from unittest.mock import patch
import zlib

import live265 as prev
from live265 import HERE, a, t, check, base
from live264 import (clock_info, compute, DecisionCounter, LOG, MODES, SIZES,
                     observations, measure, control)
from phase_request_single_slot import SingleSlot, HEADER

DEST = HERE/'records265b.zb64'
LOCK = '908f54c5d9ba0bae31ca80609e4d59dcd28b2c9757804fd9fc8dd77cc56fa644'


def pins():
    paths = (Path(__file__),HERE/'PLAN265B.md',Path(prev.__file__),prev.DEST,
             a.LAB/'phase_request_single_slot.py')
    check(a.c.digest(prev.DEST)==LOCK and HEADER.format==base.MESSAGE.format)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


class Route:
    """Only delivery of the fixed-size forecast changes."""
    def __init__(self,conn,slot):
        self.send_bytes = slot.send_bytes
        self.send = conn.send
        self.poll = conn.poll
        self.recv = conn.recv


def receiver(conn,slot,done):
    with conn:
        serial = 0
        conn.send(clock_info())
        while True:
            config = conn.recv()
            if config is None:
                return
            previous,n = config
            check(previous==serial and n!=0)
            clock = process_time_ns()
            start = now()
            counter = DecisionCounter(previous)
            conn.send(True)
            if n<0:
                while not done.acquire(False):
                    if now()-start>30_000_000_000:
                        raise TimeoutError('control did not terminate')
                serial -= n
            else:
                for pos in range(1,n+1):
                    serial += 1
                    release,issued,mask,received = slot.receive(serial,pos)
                    chosen,applied,end = counter.record(serial,pos,release,mask,issued)
                    conn.send((serial,pos,mask,chosen,received,applied,end))
                conn.send(counter.totals)
            conn.send((now()-start,process_time_ns()-clock))


def background(conn,done,work,result,size,n,serial):
    conn.send((serial,-n))
    check(conn.recv() is True)
    row,serial = control(work,result,size,n,serial)
    done.release()
    return row,serial,conn.recv()


def capture(root):
    stamp = pins()
    cls,digest = prev.implementation()
    archive = json.loads(zlib.decompress(b64decode(prev.DEST.read_bytes())))
    check(archive['verified']['binary']==digest)
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    ctx = mp.get_context('spawn')
    work,worker = ctx.Pipe()
    result,answer = ctx.Pipe(duplex=False)
    pipe,other = ctx.Pipe()
    slot = SingleSlot(ctx)
    done = ctx.Semaphore(0)
    route = Route(pipe,slot)
    children = [ctx.Process(target=compute,args=(worker,answer)),
                ctx.Process(target=receiver,args=(other,slot,done))]
    for child in children:
        child.start()
    for channel in (worker,answer,other):
        channel.close()
    runs,cpu = {},{}
    serial = 0
    try:
        info = clock_info()
        check(work.recv()==info and pipe.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial,left = background(pipe,done,work,result,size,n,serial)
                    with patch.object(base,'ContinuationHistory',cls):
                        rows,serial = measure(work,result,route,size,n,serial,
                                              observations(rec,i,mode),tree,rules)
                    center = pipe.recv()
                    after,serial,right = background(pipe,done,work,result,size,n,serial)
                    data = b''.join(LOG.pack(l,r,*row) for l,row,r in
                                    zip(before,rows,after,strict=True))
                    key = f'{i}/{mode}/{size}'
                    runs[key] = (n,a.pin(data),b64encode(data).decode('ascii'))
                    cpu[key] = left,center,right
                    original = base.unpack(archive['runs'].pop(key))
                    check(all(x[-3]==y[-3] for x,y in zip(original,base.unpack(runs[key]),strict=True)))
            print(i,serial,flush=True)
        work.send(None)
        pipe.send(None)
    finally:
        for channel in (work,pipe,result):
            channel.close()
        for child in children:
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join(5)
    check(all(c.exitcode==0 for c in children) and len(runs)==48 and serial==73056)
    check(not archive['runs'] and pins()==stamp)
    return dict(pins=stamp,runs=runs,cpu=cpu,clock=info,python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None,binary=digest)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
