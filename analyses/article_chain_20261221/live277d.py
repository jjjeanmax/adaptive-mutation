"""Interleaved in-process reception. The current outcome is held until both finish."""
from array import array
from base64 import b64decode,b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live277c as earlier
from live276d import a,t,HERE,check,clock_info,fast,observations,control,MODES,FULL,packed,LOG,compress,unpack
from live276c import now,expected,Receiver

DEST=HERE/'records277d.zb64'
LAST='ced38dbbe06faae86bb49b76259a52d1a528f879022d87f4a346a068cb0a75a5'
PATHS=('old','new')


def pins():
    paths=(Path(__file__),Path(earlier.__file__),earlier.DEST,HERE/'PLAN277D.md',
           a.LAB/'phase_request_record_receiver.pyx',a.LAB/'build_phase_record_receiver.py')
    check(a.c.digest(earlier.DEST)==LAST)
    return earlier.pins()|{f.name:a.c.digest(f) for f in paths}


def receiver():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local277d'))
    import phase_request_record_receiver as coded
    return coded,sha256(Path(coded.__file__).read_bytes()).hexdigest()


def compute(parts,participant,serial,pos,event):
    first,last=parts
    observer,sink,proofs=participant
    start=now()
    job=sink.begin(serial,pos,start)
    q=event[1]
    total=sum(v*v for v in first)
    enter=now()
    issued,got,begin,done,applied,mask,failed=sink.observe(
        job,observer,event,proofs.get(q.before))
    total+=sum(v*v for v in last)
    ready=now()
    check(total==expected(1024) and not observer.broken and not failed)
    check(start<enter<=issued<=got<=begin<=done<=ready)
    return (serial,pos,1024,total,enter,issued,got,begin,done,ready,mask,applied,failed,start)


def pair(stream,people,parts,data,n,initial,offset):
    out=[[],[]]
    check(people[0][0] is not people[1][0])
    for pos in range(1,n+1):
        event=next(stream)
        serial=initial+pos
        q=event[1]
        left=control((data,),1,1024)[0]
        split=control(parts,1,1024)[0]
        order=(pos+offset)%2
        ranks=(order,1-order)
        values=[None,None]
        for k in ranks:
            values[k]=compute(parts,people[k],serial,pos,event)
        result,witness,size=next(stream)
        check(result.token==q.token)
        closed=[None,None]
        for k in ranks:
            observer,sink,proofs=people[k]
            ticket=observer.close(result,witness,size=size,access_source=witness is not None)
            closed[k]=now()
            if q.before!=result.after:
                proofs.pop(q.before,None)
                proofs[result.after]=ticket
            check(not observer.broken and sink.active is None)
        second=control(parts,1,1024)[0]
        right=control((data,),1,1024)[0]
        for k,x in enumerate(values):
            clocks=tuple(v-x[-1] for v in (*x[4:10],closed[k]))
            row=(left,right,split,second,*x[:4],*clocks,*x[10:13])
            out[k].append(compress(row))
        check(values[0][10]==values[1][10])
    check(next(stream,None) is None)
    for k,(_,sink,_) in enumerate(people):
        check(sink.counter.totals==tuple(sum(r[-2]==m for r in out[k]) for m in range(64)))
    return out


def capture(root):
    stamp=pins()
    observer,binary=fast.implementation()
    module,digest=receiver()
    prior=json.loads(zlib.decompress(b64decode(earlier.DEST.read_bytes())))
    check(prior['binary']==binary and prior['clock']==list(clock_info()))
    tree=t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules=t.format262.table()
    jobs={path:{} for path in PATHS}
    data=array('I',range(1,1025))
    parts=data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    serial=0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        n=sum(t.p.direct(e) for e in rec['events'])
        start=FULL.index(i)*13
        for mode in MODES[start:]+MODES[:start]:
            key=f'{i}/{mode}'
            case,_,offset=mode.partition('/')
            people=[(observer(tree,rules),cls(serial),{}) for cls in (Receiver,module.Receiver)]
            stream=observations(rec,i+int(offset or 0),case)
            rows=pair(stream,people,parts,data,n,serial,i+MODES.index(mode))
            expected_masks=bytes(x[-3] for x in unpack(prior['runs'].pop(key)))
            for path,table in zip(PATHS,rows,strict=True):
                jobs[path][key]=packed(n,LOG,table)
                check(expected_masks==bytes(x[-3] for x in unpack(jobs[path][key])))
            serial+=n
        print(i,serial,flush=True)
    check(serial==113239 and not prior['runs'] and pins()==stamp)
    return dict(pins=stamp,binary=binary,receiver=digest,clock=clock_info(),python=list(sys.version_info[:3]),
                runs=jobs,original_delivery=None,corporate=None,clock_unit_ns=100)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
