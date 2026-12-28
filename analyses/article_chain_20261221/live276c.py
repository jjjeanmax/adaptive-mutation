"""Local in-process registration while a numerical job is running."""
from array import array
from base64 import b64encode,b64decode
import json
from pathlib import Path
from struct import Struct
import sys
from time import perf_counter_ns as now
import zlib

import live276b as prev
from live276b import a,t,HERE,MODES,SIZES,check,clock_info
from live270d import fast,observations,packed
from phase_request_inline_receiver import Receiver

DEST=HERE/'records276c.zb64'
LAST='f377ee746b55ad8312a5be5db261bbb3f9e69966618686fffdda231cf8b96f8d'
# Four controls, serial, pos, number of words, sum, first part, issue, receipt,
# counter entry, counter completion, work completion, close, mask, used, failed.
LOG=Struct('<15Q3B')


def pins():
    paths=(Path(__file__),Path(prev.__file__),prev.DEST,HERE/'PLAN276C.md',
           a.LAB/'phase_request_inline_receiver.py',a.LAB/'phase_request_decision_counter.py')
    check(a.c.digest(prev.DEST)==LAST)
    return prev.pins()|{f.name:a.c.digest(f) for f in paths}


def expected(n):
    return n*(n+1)*(2*n+1)//6


def control(parts,n,count):
    answer=expected(count)
    times=[]
    for _ in range(n):
        start=now()
        total=0
        for data in parts:
            total+=sum(v*v for v in data)
        end=now()
        check(total==answer and end>start)
        times.append(end-start)
    return times


def run(stream,observer,parts,n,initial):
    first,last=parts
    count=len(first)+len(last)
    goal=expected(count)
    receiver=Receiver(initial)
    rows=[]
    proofs={}
    for pos in range(1,n+1):
        event=next(stream)
        serial=initial+pos
        start=now()
        job=receiver.begin(serial,pos,start)
        q=event[1]
        total=sum(v*v for v in first)
        enter=now()
        issued,got,begin,done,applied,mask,failed=receiver.observe(
            job,observer,event,proofs.get(q.before))
        total+=sum(v*v for v in last)
        ready=now()
        result,witness,size=next(stream)
        ticket=observer.close(result,witness,size=size,access_source=witness is not None)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after]=ticket
        closed=now()
        check(total==goal and not observer.broken and result.token==q.token)
        check(start<enter<=issued<=got<=begin<=done<=ready<=closed)
        rows.append((serial,pos,count,total,*(x-start for x in
                    (enter,issued,got,begin,done,ready,closed)),mask,applied,int(failed)))
    check(next(stream,None) is None and receiver.active is None)
    check(receiver.counter.totals==tuple(sum(r[-2]==m for r in rows) for m in range(64)))
    return rows


def unpack(entry):
    n,digest,raw=entry
    buf=b64decode(raw,validate=True)
    check(n>0 and len(buf)==LOG.size*n and a.pin(buf)==digest)
    for j,row in enumerate(LOG.iter_unpack(buf),1):
        check(row[5]==j and min(row[:4])>0 and row[7]==expected(row[6]))
        check(0<row[8]<=row[9]<=row[10]<=row[11]<=row[12]<=row[13]<=row[14])
        check(1<=row[-3]<=63 and row[-2]==(row[-3] if row[11]<250_000_000 else 63))
        check(row[-1] in (0,1) and (not row[-1] or row[-3]==63))
        yield row


def capture(root):
    stamp=pins()
    observer,binary=fast.implementation()
    archive=json.loads(zlib.decompress(b64decode(prev.DEST.read_bytes())))
    check(binary==archive['binary'] and list(clock_info())==archive['clock'])
    tree=t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules=t.format262.table()
    jobs={}
    serial=0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        n=sum(t.p.direct(e) for e in rec['events'])
        for mode in MODES:
            for size in (SIZES if i%2==0 else SIZES[::-1]):
                data=array('I',range(1,size//4+1))
                parts=data[:32],data[32:]
                check(data.itemsize==4 and parts[0]+parts[1]==data)
                left=control((data,),n,len(data))
                split=control(parts,n,len(data))
                out=run(observations(rec,i,mode),observer(tree,rules),parts,n,serial)
                second=control(parts,n,len(data))
                right=control((data,),n,len(data))
                key=f'{i}/{mode}/{size}'
                rows=((l,r,b,d,*x) for l,r,b,d,x in zip(left,right,split,second,out,strict=True))
                jobs[key]=packed(n,LOG,rows)
                for y,x in zip(prev.unpack(archive['runs'].pop(key)),unpack(jobs[key]),strict=True):
                    check(x[5]==y[4] and x[6]*4==size and x[4]==serial+x[5])
                    check(x[-3]==y[-4])
                serial+=n
        print(i,serial,flush=True)
    check(not archive['runs'] and pins()==stamp and serial==24352)
    return dict(pins=stamp,binary=binary,clock=clock_info(),python=list(sys.version_info[:3]),
                runs=jobs,original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
