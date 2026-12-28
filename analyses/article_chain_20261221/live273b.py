"""Bound interlocked availability without instrumenting the numerical worker."""
from base64 import b64encode, b64decode
import json
import multiprocessing as mp
from pathlib import Path
from struct import Struct
import sys
from time import perf_counter_ns as now
import zlib

import live272b as prev
from live270d import (fast, ReportSlot, a, t, HERE, check, clock_info, observations,
                      MODES, SIZES, LOG, unpack, delivery, ReturnSlot, TimedDispatch,
                      SPIN_NS, measure, packed, unpack_telemetry, TELEMETRY, worker)

DEST = HERE/'records273b.zb64'
LAST = '21a7c013542b2b6589dcbffd83e56ee333c9849ee4b9d0faabd5f7b1f10c9005'
BRACKET = Struct('<QQQQQ')


def pins():
    paths = (Path(__file__), HERE/'PLAN273B.md', Path(prev.__file__), prev.DEST,
             a.LAB/'phase_request_atomic_signal.pyx',a.LAB/'build_phase_atomic_signal.py')
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins() | {f.name:a.c.digest(f) for f in paths}


class Publication:
    """Parent side only. The spawned reader retains the interlocked signal."""
    def __init__(self, slot):
        self.signal = slot._ready.release
        self.slot = slot
        self.rows = []

    def release(self):
        # The checked publisher has written every word. Only the publisher
        # can overwrite the slot, and only on a subsequent request.
        before = now()
        self.signal()
        after = now()
        serial,pos,start,issued,mask,_ = self.slot._data[:]
        self.rows.append((pos,issued-start,mask,before-start,after-start))

    def batch(self,n):
        output = packed(n,BRACKET,self.rows)
        self.rows.clear()
        return output


def brackets(entry):
    n,digest,raw = entry
    data = b64decode(raw,validate=True)
    check(n>0 and len(data)==n*BRACKET.size and digest==a.pin(data))
    for j,(pos,issue,mask,left,right) in enumerate(BRACKET.iter_unpack(data),1):
        check(j==pos and 1<=mask<=63 and issue<=left<=right)
        yield pos,issue,mask,left,right


def extension():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local273'))
    import phase_request_atomic_signal as atom
    return atom


def attach(slot,word):
    atom = extension()
    slot._ready = atom.Signal(word,True)
    slot._empty = atom.Signal(word,False)
    return a.pin(Path(atom.__file__).read_bytes())


def child_main(work,result,slot,dispatch,word):
    work.send(attach(slot,word))
    worker(work,result,slot,dispatch)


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
    word = ctx.RawArray('i',1)
    child = ctx.Process(target=child_main,args=(other,result,slot,dispatch,word))
    child.start()
    dispatch.control = work
    work = dispatch
    other.close()
    runs,usage,new_telemetry,signals = {},{},{},{}
    serial = 0
    try:
        signal = attach(slot,word)
        check(work.recv()==signal)
        clock = Publication(slot)
        slot._ready = clock
        publisher = delivery().Publisher(slot)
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
                    signals[key] = clock.batch(n)
                    runs[key] = packed(n,LOG, ((l,r,u,v,*row) for l,u,row,v,r in
                                    zip(before,before2,rows,after2,after,strict=True)))
                    new_telemetry[key] = packed(n,TELEMETRY,telemetry)
                    old = prev.unpack(archive['runs'].pop(key))
                    for x,y,z,w in zip(old,unpack(runs[key]),unpack_telemetry(new_telemetry[key]),
                                       brackets(signals[key]),strict=True):
                        pos,offered,poll_start,fallback = z
                        check(x[-4]==y[-4] and y[4]==pos and offered<=y[8] and poll_start<=y[5])
                        check(not fallback or y[5]-poll_start>=SPIN_NS)
                        check(w[:3]==(pos,y[8],y[-4]) and w[4]<=y[11] and w[3]<=y[12])
                        check(y[-1] or y[6]<=w[4])
            print(i,serial,flush=True)
        work.send(None)
    finally:
        work.close()
        child.join(10)
        if child.is_alive():
            child.terminate()
            child.join(5)
    check(child.exitcode==0 and len(runs)==48 and serial==121760 and not archive['runs'])
    check(word[0]==0 and pins()==stamp)
    return dict(pins=stamp,runs=runs,usage=usage,clock=info,python=list(sys.version_info[:3]),
                delivery=delivery_hash,signal=signal,original_delivery=None,corporate=None,binary=binary,
                new_telemetry=new_telemetry,signals=signals)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
