"""One local, paired registration timing run. Hides all current outcomes."""
from array import array
from base64 import b64encode, b64decode
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture330 as run
from capture330 import cap, check, digest, d, DenialUnion
from phase_request_open_rejoin import Rejoin
from phase_request_ingress import WIRE
from live327 import now, expected, control, clock_info, prior

DEST = HERE/'records330t.zb64'
ARMS = ('expanded','union')
PIN = '1a1d7a6bd605bf90e277d1633094c736a5855b6dff68873b896d17bf9c94020a'


def pins():
    check(digest(run.DEST)==PIN)
    return run.pins() | {f.name:digest(f) for f in (HERE/'PLAN330T.md', Path(__file__),
        HERE/'live327.py',HERE/'score330t.py',HERE/'score327.py',HERE/'score321t.py',
        HERE/'score330.py',d.LAB/'phase_request_record_receiver.pyx')}


def compute(parts, model, sink, serial, pos, event, subtype, locators, services):
    first,rest = parts
    start = now()
    ticket = sink.begin(serial,pos,start)
    total = sum(v*v for v in first)
    enter = now()
    replies = rotations = ()
    if model.opening is not None:
        token = model.opening[1].token
        replies,rotations = d.snapshot(locators,token,event[0],30,services)
    mask = model.issue(event,subtype=subtype,replies=replies,rotations=rotations)
    issued = now()
    payload = WIRE.pack(b'PH01',ticket.serial,ticket.position,ticket.started,mask,issued)
    got,begin,done,applied = sink.receive(ticket,payload)
    total += sum(v*v for v in rest)
    ready = now()
    check(total==expected(1024) and sink.active is None)
    check(start<enter<=issued<=got<=begin<=done<=ready)
    return start,enter,issued,got,begin,done,ready,mask,applied


def measure(stream,routes,gap,locators,engines,serial,offset,data,parts):
    rows = ([],[])
    services = {}
    for j,event in enumerate(stream):
        q = event[1]
        token,site,typ = routes[j]
        check(token==q.token and services.setdefault(site,len(services))==q.service)
        subtype = typ if q.kind==4 else None
        order = (0,1) if (j+offset)%2==0 else (1,0)
        left = control((data,),1,1024)[0]
        split = control(parts,1,1024)[0]
        jobs,updates = [None,None],[None,None]
        for k in order:
            jobs[k] = compute(parts,*engines[k],serial+j+1,j+1,event,subtype,locators,services)
        grants, reply, drop = next(stream)
        if j==gap:
            check(grants is not None and reply is None)
            grants = ()
        for k in order:
            t = now()
            engines[k][0].finish(q.token,authorizations=grants,ordinary=reply)
            updates[k] = now()-t
        other = control(parts,1,1024)[0]
        right = control((data,),1,1024)[0]
        for k,(start,*clocks,mask,applied) in enumerate(jobs):
            elapsed = tuple(t-start for t in clocks)
            rows[k].append((left,right,split,other,*elapsed,elapsed[-1]+updates[k],
                            mask,applied,int(j==gap),int(drop)))
    for model,sink in engines:
        check(sum(sink.totals)==len(routes) and model.fallback.missing==1)
    return rows


def cases():
    cases = {}
    for name,(known,side,*_) in json.loads(d.prior.DEST.read_bytes())['runs'].items():
        if side>=0:
            i,m,gap = map(int,name.split('/'))
            check(known and side in (0,1) and (i,m,side) not in cases)
            cases[i,m,side] = gap
    check(len(cases)==392)
    return cases


def masks(saved,previous,key):
    return (cap.unpack(previous[key][0])[5::6],cap.unpack(saved[key][2][0])[::4])


def capture(root):
    stamp = pins()
    cap.audit.provenance(root)
    _,wire,binary,factory = d.prior.prior.engines()
    selected = cases()
    saved = json.loads(run.DEST.read_bytes())['runs']
    previous = json.loads(d.DEST.read_bytes())['runs']
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    frames,index = [],[]
    serial = 0
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        locators = d.sources(rec)
        routes = [(e['request_id'],e['target'],d.v.h.subtype(e['path']))
                  for e in rec['events'] if cap.p.direct(e)]
        for r in range(49):
            m = (r+13*cap.FULL.index(i))%49
            for side in ((r+i)%2,1-(r+i)%2):
                gap = selected.pop((i,m,side))
                engines = ((Rejoin(factory,allow_missing_kind=True),wire(serial)),
                           (DenialUnion(factory),wire(serial)))
                stream = cap.stream(rec,i,cap.MODES[m])
                rows = measure(stream,routes,gap,locators,engines,serial,i+m+side,data,parts)
                targets = masks(saved,previous,f'{i}/{m}/{gap}')
                codes = []
                for group,mask in zip(rows,targets,strict=True):
                    check(bytes(x[11] for x in group)==mask)
                    n,code,frame = prior.frame(group)
                    check(prior.unpack(n,code,frame)==group)
                    codes.append(code)
                    frames.append(frame)
                index.append([i,m,side,gap,n,*codes])
                serial += n
        print(i,serial,flush=True)
    check(not selected and serial==226478 and stamp==pins())
    header = dict(index=index,pins=stamp,binary=binary,clock=clock_info(),ns=1,
                  python=list(sys.version_info[:3]),extra_delay_ms=30,
                  last_clock='ready plus own update duration',delivery=None)
    raw = json.dumps(header,separators=(',',':'),sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(raw+b'\n'+b''.join(frames),9))+b'\n'


def load(pin):
    check(len(pin)==64 and digest(DEST)==pin)
    head,buf = zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True)).split(b'\n',1)
    meta = json.loads(head)
    check(meta['pins']==pins() and meta['ns']==1 and meta['extra_delay_ms']==30)
    out,selected,start = {},cases(),0
    for i,m,side,gap,n,*codes in meta['index']:
        check(selected.pop((i,m,side))==gap and len(codes)==2)
        for arm,code in zip(ARMS,codes,strict=True):
            end = start+n*prior.ROW.size
            out[i,m,side,arm] = prior.unpack(n,code,buf[start:end])
            start = end
    check(not selected and start==len(buf) and len(out)==784)
    return out


if __name__=='__main__':
    check(sys.argv[2:]==['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),len(payload))
