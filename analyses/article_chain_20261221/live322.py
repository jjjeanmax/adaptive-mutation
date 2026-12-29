"""One timing pass on the passive local 4 KiB worker. Never consume a response before register."""
from array import array
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture322 as cap
from capture322 import digest, FULL, MODES, check
from live276c import now, control, expected, clock_info
import live321t as prior

SEALED = 'f23d43806a5e584e40d7c07d1270a71b7989e499591bab307901f7639f37d5ac'
DEST = HERE/'records322.zb64'


def pins():
    check(digest(cap.DEST)==SEALED)
    return cap.pins() | {f.name:digest(f) for f in
             (Path(__file__),cap.DEST,Path(prior.__file__),HERE/'live276c.py')}


def local(stream,model,sink,base,data,parts):
    first,rest = parts
    out = []
    for event in stream:
        pos = len(out)+1
        left = control((data,),1,1024)[0]
        split = control(parts,1,1024)[0]
        start = now()
        job = sink.begin(base+pos,pos,start)
        total = sum(v*v for v in first)
        enter = now()
        issued,got,begin,done,applied,mask,failed = model.register(sink,job,event)
        total += sum(v*v for v in rest)
        ready = now()
        auth,ordinary,drop = next(stream)
        accepted = model.finish(event[1].token,authorizations=auth,ordinary=ordinary)
        closed = now()
        other = control(parts,1,1024)[0]
        right = control((data,),1,1024)[0]
        check(total==expected(1024) and accepted and not failed and sink.active is None)
        check(start<enter<=issued<=got<=begin<=done<=ready<=closed)
        clocks = left,right,split,other,*(t-start for t in (enter,issued,got,begin,done,ready,closed))
        check(min(clocks)>0)
        out.append((*clocks,mask,applied,int(auth is not None),int(drop)))
    check(sum(sink.totals)==len(out))
    return out


def capture(root):
    origin = pins()
    cap.audit.provenance(root)
    forecasts = json.loads(cap.DEST.read_bytes())
    factory, receiver, binary = cap.engines()
    check(forecasts['binary']==binary and forecasts['pins']==cap.pins())
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    serial = 0
    frames,index = [],[]
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        offset = FULL.index(i)*13
        for mode in MODES[offset:]+MODES[:offset]:
            rows = local(cap.stream(rec,i,mode),factory(),receiver(serial),serial,data,parts)
            actual = bytes(r[11] for r in rows)
            check(actual==cap.unpack(forecasts['records'][f'{i}/{mode}'])[::2])
            n,pin,columns = prior.frame(rows)
            check(prior.unpack(n,pin,columns)==rows)
            index.append((i,mode,n,pin))
            frames.append(columns)
            serial += n
        print(i,serial,flush=True)
    check(serial==113239 and origin==pins())
    header = dict(index=index,pins=origin,binary=binary,clock=clock_info(),ns=1,
                  python=list(sys.version_info[:3]),corporate=None,original_delivery=None)
    meta = json.dumps(header,separators=(',',':'),sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(meta+b'\n'+b''.join(frames),9))+b'\n'


if __name__=='__main__':
    check(sys.argv[2:]==['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),len(payload))
