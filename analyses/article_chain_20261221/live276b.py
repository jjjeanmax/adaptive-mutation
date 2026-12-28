"""One complete timed numerical series with a shorter early polling gap."""
from array import array
from base64 import b64encode
from pathlib import Path
import json
import sys
from time import perf_counter_ns as now,process_time_ns as cpu
from unittest.mock import patch
import zlib

import live272b as original
import live273b as prev
from live270d import DecisionCounter,delivery,clock_info
from live272b import HERE,a,t,check,MODES,SIZES,unpack,unpack_telemetry,brackets
from phase_request_probe_layout import EARLY,parts


DEST=HERE/'records276b.zb64'
LAST='d89c0813c30a07a383b771ee66ee2cdf1452d20f0fb1fd003dbb710a72e31ccb'
original_pins=prev.pins()


def pins():
    paths=(Path(__file__),HERE/'PLAN276.md',Path(prev.__file__),prev.DEST,
           a.LAB/'phase_request_probe_layout.py')
    check(a.c.digest(prev.DEST)==LAST)
    return original_pins|{f.name:a.c.digest(f) for f in paths}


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
            check(list(map(len, blocks)) == list(EARLY)+[128]*(size//512-8))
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
    # Reuse the complete original five-way schedule. Only the worker changes.
    with patch.object(original,'worker',worker),patch.object(original,'pins',pins):
        return original.capture(root)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
