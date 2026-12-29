"""One local timing pass, complete history. No target labels in this program."""
from array import array
from base64 import b64encode, b64decode
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture326c as v
from live322 import cap, check, digest, FULL, MODES, now, control, expected, clock_info, prior
from phase_request_intake_selected import Selected

DEST = HERE/'records326t.zb64'
PIN = 'cd7fc8b4e154849b2dd0a873dbf046395ab9ec21c24a76bf9393b6534040bb6c'


def pins():
    paths = (Path(__file__), HERE/'PLAN326T.md', HERE/'score326t.py',
             HERE/'score325t.py', HERE/'score322.py', HERE/'score321t.py',
             HERE/'live322.py', HERE/'live276c.py', HERE/'verify297.py',
             cap.a.LAB/'phase_request_intake_selected.py',
             cap.a.LAB/'tests/test_phase_request_intake_selected.py')
    check(digest(v.DEST)==PIN)
    return v.pins() | {f.name:digest(f) for f in paths}


def routine(factory, saved):
    for mode in ('opened','missing'):
        for (order,kinds,step), reference in zip(v.h.b.cases(),saved[mode],strict=True):
            obs = factory()
            types = v.a.ctrl.historical_subtypes(mode,kinds,order)
            stream = v.h.b.observations(mode,order,kinds,step)
            result = []
            for event in stream:
                q = event[1]
                result.append(obs.issue(event,subtype=types.get(q.token)))
                r,bit,size,auth = next(stream)
                if auth:
                    ok = obs.finish(q.token,authorizations=(cap.ing.Grant(
                        q.token,q.before,q.service,r.after,bit),))
                else:
                    ok = obs.finish(q.token,ordinary=(r,bit,size))
                check(ok and not obs.disabled)
            check(result[-5:]==[row[1] for row in reference])


def local(stream, model, sink, serial, data, parts, types):
    first,rest = parts
    out = []
    for event in stream:
        pos = len(out)+1
        q = event[1]
        sub = types.get(q.token) if q.kind==4 else None
        left = control((data,),1,1024)[0]
        split = control(parts,1,1024)[0]
        start = now()
        job = sink.begin(serial+pos,pos,start)
        total = sum(v*v for v in first)
        enter = now()
        issued,got,begin,done,applied,mask,failed = model.register(sink,job,event,subtype=sub)
        total += sum(v*v for v in rest)
        ready = now()
        auth,ordinary,drop = next(stream)
        accepted = model.finish(q.token,authorizations=auth,ordinary=ordinary)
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
    forecasts = json.loads(v.DEST.read_bytes())
    make,receiver,binary = cap.engines()
    check(forecasts['binary']==binary and forecasts['pins']==v.pins())
    table = json.loads(v.h.MODEL.read_bytes())['tables']['kind']
    factory = lambda: Selected(make(),table)
    routine(factory,forecasts['controls'])
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    serial = 0
    frames,index = [],[]
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        types = {e['request_id']:v.h.subtype(e['path']) for e in rec['events'] if cap.p.direct(e)}
        offset = FULL.index(i)*13
        for mode in MODES[offset:]+MODES[:offset]:
            rows = local(cap.stream(rec,i,mode),factory(),receiver(serial),serial,data,parts,types)
            check(bytes(r[11] for r in rows)==cap.unpack(forecasts['records'][f'{i}/{mode}'])[1::5])
            n,pin,columns = prior.frame(rows)
            check(prior.unpack(n,pin,columns)==rows)
            index.append((i,mode,n,pin))
            frames.append(columns)
            serial += n
        print(i,serial,flush=True)
    check(serial==113239 and origin==pins())
    header = dict(index=index,pins=origin,binary=binary,clock=clock_info(),ns=1,forecasts=PIN,
                  python=list(sys.version_info[:3]),corporate=None,original_delivery=None)
    meta = json.dumps(header,separators=(',',':'),sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(meta+b'\n'+b''.join(frames),9))+b'\n'


def load(pin):
    check(len(pin)==64 and digest(DEST)==pin)
    head,buf = zlib.decompress(b64decode(DEST.read_bytes().strip(), validate=True)).split(b'\n',1)
    info = json.loads(head)
    check(info['pins']==pins() and info['ns']==1 and info['forecasts']==PIN)
    out,start = {},0
    for i,m,n,signature in info['index']:
        end = start+n*prior.ROW.size
        check((i,m) not in out)
        out[i,m] = prior.unpack(n,signature,buf[start:end])
        start = end
    check(start==len(buf) and len(out)==196)
    return out


if __name__=='__main__':
    check(sys.argv[2:]==['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),len(payload))
