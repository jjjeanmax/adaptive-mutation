"""Prespecified 49 loss patterns, 4 complete phase runs, one 4 KiB worker."""
from array import array
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib

import capture274d as held
import live276c as prev
from live276c import a,t,HERE,check,clock_info,fast,observations,control,run
from live270d import packed
from struct import Struct

DEST=HERE/'records276d.zb64'
LAST='b8dfb11144c685de61afd290bbe74025197b01c5bd165cefa1ecbe6f1284e4ca'
SOURCE='04e82a8f83a8d734da3fe245b85d3f6bb3ed4861a55ccacbc981dc4f3e218e8d'
FULL=(4,5,10,11)
MODES=held.base.MODES
# Save full durations as integer counts of the observed 100 ns quantum.
# Unaligned clocks or overflow must never silently round the durations.
LOG=Struct('<11Q3B')


def pins():
    paths=(Path(__file__),Path(prev.__file__),prev.DEST,HERE/'PLAN276D.md',
           Path(held.__file__),held.DEST)
    check(a.c.digest(prev.DEST)==LAST and a.c.digest(held.DEST)==SOURCE)
    return prev.pins()|{f.name:a.c.digest(f) for f in paths}


def compress(row):
    check(len(row)==18 and row[6]==1024 and row[7]==prev.expected(1024))
    times=(*row[:4],*row[8:15])
    check(all(v%100==0 for v in times))
    return (*(v//100 for v in times),*row[-3:])


def unpack(entry):
    n,digest,raw=entry
    buf=b64decode(raw,validate=True)
    check(a.pin(buf)==digest and n*LOG.size==len(buf))
    for row in LOG.iter_unpack(buf):
        v=tuple(x*100 for x in row[:-3])
        check(min(v)>0 and tuple(sorted(v[4:]))==v[4:])
        check(1<=row[-3]<=63 and row[-2]==(row[-3] if v[7]<250000000 else 63))
        check(row[-1] in (0,1))
        yield (*v,*row[-3:])


def capture(root):
    stamp=pins()
    observer,binary=fast.implementation()
    archive=json.loads(zlib.decompress(b64decode(prev.DEST.read_bytes())))
    check(binary==archive['binary'] and list(clock_info())==archive['clock'])
    tree=t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules=t.format262.table()
    baseline=json.loads(held.DEST.read_bytes())
    check(baseline['pins']==held.pins())
    jobs={}
    serial=0
    data=array('I',range(1,1025))
    parts=data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        n=sum(t.p.direct(e) for e in rec['events'])
        start=FULL.index(i)*13
        for mode in MODES[start:]+MODES[:start]:
            key=f'{i}/{mode}'
            case,_,offset=mode.partition('/')
            left=control((data,),n,len(data))
            split=control(parts,n,len(data))
            out=run(observations(rec,i+int(offset or 0),case),observer(tree,rules),parts,n,serial)
            second=control(parts,n,len(data))
            right=control((data,),n,len(data))
            rows=[(l,r,b,d,*x) for l,r,b,d,x in zip(left,right,split,second,out,strict=True)]
            check(all(x[4]==serial+j and x[5]==j for j,x in enumerate(rows,1)))
            jobs[key]=packed(n,LOG,map(compress,rows))
            buf,total,h=baseline['records'].pop(key)
            raw=zlib.decompress(b64decode(buf,validate=True))
            check(n==total and a.pin(raw)==h)
            check(raw[::len(held.Prediction._fields)]==bytes(x[-3] for x in unpack(jobs[key])))
            serial+=n
        print(i,serial,flush=True)
    check(pins()==stamp and serial==113239 and len(jobs)==196)
    return dict(pins=stamp,binary=binary,clock=clock_info(),python=list(sys.version_info[:3]),
                runs=jobs,original_delivery=None,corporate=None,clock_unit_ns=100)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
