"""Earlier checkpoints with unchanged measurement, count and return channel."""
from array import array
from base64 import b64encode, b64decode
import json
import multiprocessing as mp
from pathlib import Path
import sys
from time import perf_counter_ns as now, process_time_ns as cpu
import zlib

import live270b as prev
from live270b import (fast, ReportSlot, a, t, HERE, check, clock_info, observations,
                      MODES, SIZES, LOG, DecisionCounter, unpack, delivery, ReturnSlot,
                      TimedDispatch, SPIN_NS, measure, packed, unpack_telemetry, TELEMETRY)

DEST = HERE/'records270d.zb64'
LAST = 'f7fb08cd5cd94075333482f6f045f1b1bccca7d64f1998768b989106058152dd'


def pins():
    paths = (Path(__file__), HERE/'PLAN270D.md', Path(prev.__file__), prev.DEST)
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def parts(data):
    if data.itemsize!=4 or len(data)<1024 or len(data)%128:
        raise ValueError('incomplete workload')
    return [*(data[i:i+32] for i in range(0,128,32)),data[128:512],
            *(data[i:i+128] for i in range(512,len(data),128))]


def worker(work,result,slot,dispatch):
    with work:
        Receiver = delivery().Receiver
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
            blocks = parts(data)
            check(list(map(len, blocks)) == [32]*4+[384]+[128]*(size//512-4))
            counter = DecisionCounter(serial)
            observe = Receiver(slot,counter) if n<0 else None
            work.send(True)
            begin,spent0 = now(),cpu()
            for pos in range(1,abs(n)+1):
                serial += 1
                start,arrived = dispatch.receive(serial,pos)
                if n>0 and raw_size>0:
                    value = sum(v*v for v in data)
                    ready = now()
                else:
                    if observe is not None:
                        observe.begin(serial,pos,start)
                        observe.observe(False)
                    value = count = 0
                    for j,block in enumerate(blocks):
                        value += sum(v*v for v in block)
                        count += len(block)
                        if observe is not None and observe.applied is None and j+1<len(blocks):
                            observe.observe(j+2==len(blocks))
                    ready = now()
                    check(count*4==size)
                if n>0:
                    fields = (serial,pos,start,arrived,0,0,0,0,ready,value,0,0,0,0,0,0,0)
                else:
                    probe,received,use,end,issued,mask,chosen,present = observe.applied
                    if not present:
                        release,issued,mask,received = slot.receive(serial,pos)
                        check(release==start)
                    fields = (serial,pos,start,arrived,probe,received,use,end,ready,
                              value,issued,mask,chosen,present,observe.attempts,observe.spent,count)
                result.send(fields,dispatch.poll_start,dispatch.fallback)
            if n<0:
                work.send(counter.totals)
            work.send((cpu()-spent0,now()-begin))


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
    result = ReturnSlot(ctx)
    slot = ReportSlot(ctx)
    dispatch = TimedDispatch(ctx,None)
    child = ctx.Process(target=worker,args=(other,result,slot,dispatch))
    child.start()
    publisher = delivery().Publisher(slot)
    dispatch.control = work
    work = dispatch
    other.close()
    runs,usage,new_telemetry = {},{},{}
    serial = 0
    try:
        info = clock_info()
        check(work.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,_,serial,u1 = measure(work,result,publisher,size,n,serial)
                    before2,_,serial,u2 = measure(work,result,publisher,-size,n,serial)
                    rows,telemetry,serial,u3 = measure(work,result,publisher,size,n,serial,
                                          observations(rec,i,mode),observer(tree,rules))
                    after2,_,serial,u4 = measure(work,result,publisher,-size,n,serial)
                    after,_,serial,u5 = measure(work,result,publisher,size,n,serial)
                    key = f'{i}/{mode}/{size}'
                    usage[key] = (u1,u2,u3,u4,u5)
                    runs[key] = packed(n,LOG, ((l,r,u,v,*row) for l,u,row,v,r in
                                    zip(before,before2,rows,after2,after,strict=True)))
                    new_telemetry[key] = packed(n,TELEMETRY,telemetry)
                    old = prev.unpack(archive['runs'].pop(key))
                    for x,y,z in zip(old,unpack(runs[key]),unpack_telemetry(new_telemetry[key]),strict=True):
                        pos,offered,poll_start,fallback = z
                        check(x[-4]==y[-4] and y[4]==pos and offered<=y[8] and poll_start<=y[5])
                        check(not fallback or y[5]-poll_start>=SPIN_NS)
            print(i,serial,flush=True)
        work.send(None)
    finally:
        work.close()
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join(5)
    check(child.exitcode==0 and len(runs)==48 and serial==121760 and not archive['runs'])
    check(pins()==stamp)
    return dict(pins=stamp,runs=runs,usage=usage,clock=info,python=list(sys.version_info[:3]),
                delivery=delivery_hash,original_delivery=None,corporate=None,binary=binary,
                new_telemetry=new_telemetry)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
