"""Hold the same receiver and numerical workload fixed. Swap only the phase engine."""
from array import array
from base64 import b64encode
import json
from pathlib import Path
import sys
import zlib

import check297 as test
import score277d as last
import live277d as old
from live277d import (a, t, HERE, check, MODES, FULL, PATHS, Receiver, pair,
                      observations, LOG, unpack, packed, clock_info)

DEST = HERE/'records297.zb64'
MATCH = '676c8af21f70dde4a99560fdc3f817ca06517247f411db6a371229961a81502e'


def pins():
    fresh = test.delta()
    check(a.c.digest(test.OUT)==MATCH and json.loads(test.OUT.read_bytes())['pins']==fresh)
    check(fresh[old.DEST.name]==last.LOCK)
    return old.pins() | fresh | {test.OUT.name:MATCH, Path(__file__).name:a.c.digest(Path(__file__))}


def capture(root):
    stamp = pins()
    left,right,binary,dense = test.engines()
    prior = last.read(old,last.LOCK)
    check(prior['binary']==binary and prior['clock']==list(clock_info()))
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    jobs = {k:{} for k in PATHS}
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    serial = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        n = sum(t.p.direct(e) for e in rec['events'])
        start = FULL.index(i)*13
        for mode in MODES[start:]+MODES[:start]:
            key = f'{i}/{mode}'
            case,_,offset = mode.partition('/')
            people = [(observer(tree,rules), Receiver(serial), {}) for observer in (left,right)]
            stream = observations(rec,i+int(offset or 0),case)
            rows = pair(stream,people,parts,data,n,serial,i+MODES.index(mode))
            for path,table in zip(PATHS,rows,strict=True):
                jobs[path][key] = packed(n,LOG,table)
                masks = bytes(x[-3] for x in unpack(prior['runs'][path].pop(key)))
                check(masks==bytes(x[-3] for x in unpack(jobs[path][key])))
            serial += n
        print(i,serial,flush=True)
    check(serial==113239 and not any(prior['runs'].values()) and pins()==stamp)
    return dict(pins=stamp,binary=binary,dense=dense,clock=clock_info(),python=list(sys.version_info[:3]),
                runs=jobs,original_delivery=None,corporate=None,clock_unit_ns=100)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
