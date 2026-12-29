"""One local passive measurement. No labels, remote calls or active response."""
from array import array
from base64 import b64encode,b64decode
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct
import sys
from time import perf_counter_ns as now
import zlib
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score321 as s
from score321 import src,check,cap,digest,d
from live276c import control,expected,clock_info,Receiver
import phase_request_inline_receiver as receiver
import phase_request_decision_counter as sink

DEST = HERE/'records321t.zb64'
FULL = (4,5,10,11)
MODES = cap.MODES
# Four controls, enter, issue, receive, begin, done, end, close. Last 4 bytes
# are issued set, applied set, late linkage flag and hidden field flag.
ROW = Struct('<11Q4B')


def pins():
    check(digest(src.DEST)==s.SEAL)
    return {**src.pins(), **{f.name:digest(f) for f in (HERE/'PLAN321T.md',Path(__file__),
        HERE/'live276c.py',Path(receiver.__file__),Path(sink.__file__),src.DEST)}}


def frame(rows):
    buf = b''.join(ROW.pack(*r) for r in rows)
    return (len(rows),sha256(buf).hexdigest(),
            b''.join(buf[j::ROW.size] for j in range(ROW.size)))


def unpack(n, pin, raw):
    check(len(raw)==n*ROW.size)
    buf = bytearray(len(raw))
    for j in range(ROW.size):
        buf[j::ROW.size] = raw[j*n:(j+1)*n]
    check(sha256(buf).hexdigest()==pin)
    return list(ROW.iter_unpack(buf))


def prepared(masked,rec,i,mode):
    kind,_,offset = mode.partition('/')
    lost = iter(d.p.f.m.losses(sys.maxsize,kind.removeprefix('both_'),i+int(offset or 0)))
    # Align to original request positions, but never send a deleted event
    # to the estimator, including its type, size, service or session fields.
    missing = {x['request_id']:next(lost) for x in rec['events'] if d.p.direct(x)}
    stream = src.events(masked,i,'both')
    for batch,at,site,q,op,position in stream:
        drop = missing[q.token]
        if drop:
            q = q._replace(kind=0)
            op = None
        yield batch,at,site,q,op,position,drop
        outcome,bit,size,source = next(stream)
        if drop:
            outcome = outcome._replace(status=None)
        yield outcome,bit,size,source


def measure(stream,model,data,parts,base):
    reg = Receiver(base)
    rows = []
    first,rest = parts
    for batch,at,site,q,op,position,drop in stream:
        j = len(rows)+1
        left = control((data,),1,1024)[0]
        split = control(parts,1,1024)[0]
        late = model.delayed
        start = now()
        job = reg.begin(base+j,j,start)
        total = sum(v*v for v in first)
        enter = now()
        for message,pos in batch:
            model.register(message,position=pos)
        mask = model.issue(at,site,q,op,position=position)
        issued = now()
        received,begin,done,applied = reg.receive(job,mask,issued)
        total += sum(v*v for v in rest)
        ready = now()
        model.close(*next(stream))
        closed = now()
        second = control(parts,1,1024)[0]
        right = control((data,),1,1024)[0]
        check(total==expected(1024) and not model.stopped and reg.active is None)
        check(start<enter<=issued<=received<=begin<=done<=ready<=closed)
        durations = (left,right,split,second,
                     *(x-start for x in (enter,issued,received,begin,done,ready,closed)))
        check(all(x>0 for x in durations))
        rows.append((*durations,mask,applied,model.delayed-late,int(drop)))
    check(sum(reg.counter.totals)==len(rows))
    return rows


def capture(root):
    origin = pins()
    src.reference.provenance(root)
    forecasts = json.loads(src.DEST.read_bytes())['results']
    setup = cap.base.f.model()
    table = json.loads(d.a.old.c.MODEL.read_bytes())['tables']['kind']
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    serial = 0
    frames = []
    details = []
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in FULL:
            continue
        masked = d.masked(rec)
        offset = FULL.index(i)*13
        for mode in MODES[offset:]+MODES[:offset]:
            model = src.alg.DeferredLink(setup,table,order='journal',late='journal')
            rows = measure(prepared(masked,rec,i,mode),model,data,parts,serial)
            if mode=='clean':
                check([x[-4] for x in rows]==[x[-1] for x in src.decode(forecasts[i]['both'])])
            n,pin,columns = frame(rows)
            check(unpack(n,pin,columns)==rows)
            details.append((i,mode,n,pin))
            frames.append(columns)
            serial += n
        print(i,serial,flush=True)
    check(serial==94325 and origin==pins())
    header = dict(pins=origin,clock=clock_info(),index=details,python=list(sys.version_info[:3]),
                  ns=1,corporate=None,original_delivery=None)
    head = json.dumps(header,separators=(',',':'),sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(head+b'\n'+b''.join(frames),9))+b'\n'


if __name__=='__main__':
    check(sys.argv[2:]==['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),len(payload))
