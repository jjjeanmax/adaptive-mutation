"""Measure checked publication and receipt at the same boundaries as 268A."""
from array import array
from base64 import b64encode,b64decode
import json
import multiprocessing as mp
from pathlib import Path
import sys
import zlib
from time import perf_counter_ns as now, process_time_ns as cpu
import live268a as prev
from live268a import (fast, ReadyWorker, ReportSlot, parts, a, t, HERE, check,
                      clock_info, control, observations, MODES, SIZES, LOG,
                      DecisionCounter, RESULT, blocks, unpack, measure)

DEST = HERE/'records269b.zb64'
LAST = '7cb8278d12575b0d1e43b6d68648f84c1fa647cb0075bd7235915657055ac942'


def delivery():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local269'))
    import phase_request_checked_delivery as dispatch
    return dispatch


def pins():
    paths = (Path(__file__),HERE/'PLAN269.md',Path(prev.__file__),prev.DEST,
             a.LAB/'phase_request_checked_delivery.pyx',a.LAB/'build_phase_checked_delivery.py')
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


def worker(work,result,slot,dispatch):
    with work,result:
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
            # Same integers in order. Never construct slices during a task.
            blocks = parts(data)
            check(list(map(len, blocks)) == [32,96]+[128]*(size//512-1))
            counter = DecisionCounter(serial)
            observe = Receiver(slot,counter) if n<0 else None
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
    slot = ReportSlot(ctx)
    # Only the parent sends control messages to the worker through this end.
    dispatch = ReadyWorker(ctx,None)
    child = ctx.Process(target=worker,args=(other,answer,slot,dispatch))
    child.start()
    publisher = delivery().Publisher(slot)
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
                    rows,serial = measure(work,result,publisher,size,n,serial,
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
                delivery=a.pin(Path(delivery().__file__).read_bytes()),original_delivery=None,corporate=None,binary=binary)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
