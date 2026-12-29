"""Reproduce the 301C input stream and add evidence at issue time."""
from base64 import b64decode, b64encode
from hashlib import sha256
from itertools import chain
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture301c as old
from capture301c import cap, check, ctrl
import phase_request_denial_classes as new

DEST = HERE/'forecasts311.json'
PIN = '1fee92e4ee19716e10dd5fbde80e5b42f8b8c8273db57b3ed4c27f1bb1bdd44c'


def pins():
    check(cap.a.c.digest(old.DEST)==PIN)
    return {p.name:cap.a.c.digest(p) for p in (old.DEST,Path(old.__file__),
        HERE/'PLAN311.md',Path(new.__file__),Path(__file__),Path(old.route.__file__),
        Path(cap.__file__),Path(ctrl.__file__))}


def packed(rows):
    raw = bytes(x for row in rows for x in row)
    check(len(raw)==len(new.ARMS)*len(rows))
    return [len(rows),b64encode(zlib.compress(raw,9)).decode(),sha256(raw).hexdigest()]


def unpack(entry):
    n,blob,pin = entry
    raw = zlib.decompress(b64decode(blob,validate=True))
    check(n*len(new.ARMS)==len(raw) and sha256(raw).hexdigest()==pin and 1<=min(raw)<=max(raw)<=63)
    return list(zip(*[iter(raw)]*len(new.ARMS),strict=True))


def issue(stream, sub, base):
    engine = new.DenialClasses()
    changes = set()
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        op = sub.get(q.token) if q.kind==4 else None
        masks = engine.issue(next(base),at,q,receipts,changed=reset,subtype=op)
        check(not engine.stopped)
        yield masks
        result,bit,size,source = next(stream)
        engine.close(result,bit,verified=source)
        check(not engine.stopped)
    check(next(base,None) is None)


def schedules():
    return chain(ctrl.scenarios(),old.old.logical(),old.parent.extra(),old.extra())


def challenge():
    # Keep the same suffix and rights. Change only the observations prior to opening.
    for prefix in ('','T','CT','XT','CXT','CXTT','XCT','?XT'):
        for delay in ctrl.d.STEPS:
            stream = []
            key = 'user'
            receipts = notes = ()
            for j,s in enumerate(prefix+'O'+'C'*20):
                before = key
                token,at = str(j),(j+1)*delay
                op = 'O' if s=='T' else s
                ok = j>=len(prefix)
                auth = op=='O'
                call = ctrl.d.Call(token,before,'POST' if auth else 'GET',0,ctrl.KINDS.get(op,0))
                stream.append((at,call,receipts,None,None,notes))
                if ok and auth:
                    key = 'renewed'
                stream.append((ctrl.d.Result(token,key,200 if ok else 401,False),
                               ok if auth else None,ctrl.SIZES[op] if ok else 25,auth))
                receipts = (ctrl.d.Seen(token,key,at+1),)
                notes = (ctrl.Note(token,before,key,at+1,at+1,ok),)
            yield prefix or 'none',delay,stream


def derived(stream,sub,setup,table):
    primary = list(old.c.b.issued(iter(stream),setup))
    base = list(old.answers(iter(stream),iter(primary),sub,table))
    rows = list(issue(iter(stream),sub,(row.wide_second for row in base)))
    return base,rows


def run(root):
    origin = pins()
    doc = json.loads(old.DEST.read_bytes())
    check(doc['pins']==old.pins() and tuple(doc['arms'])==old.ARMS)
    archived = {}
    observed = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        sub = {e['request_id']:old.c.subtype(e['path']) for e in rec['events']
               if cap.base.f.t.p.direct(e)}
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            base = old.unpack(doc['archive'].pop(key))
            out = list(issue(cap.remote(rec,i,mode),sub,(row[4] for row in base)))
            check(len(out)==len(base))
            archived[key] = packed(out)
    check(not doc['archive'] and len(archived)==588)
    setup = cap.base.f.model()
    table = json.loads(old.c.MODEL.read_bytes())['tables']['kind']
    for (name,meta,stream,sub,_),stored in zip(schedules(),doc['control'],strict=True):
        check([name,json.loads(json.dumps(meta))]==stored[:2])
        base,out = derived(stream,sub,setup,table)
        size = len(stored[2])
        check([list(v) for v in base[-size:]]==stored[2])
        observed.setdefault(name,[]).extend(out[-size:])
    probes = []
    for prefix,delay,stream in challenge():
        base,out = derived(stream,{},setup,table)
        probes.append([prefix,delay,packed(out[-20:])])
    return dict(pins=origin,arms=new.ARMS,archive=archived,
                controls={k:packed(v) for k,v in observed.items()},challenge=probes)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST,run(Path(sys.argv[1])),len(sys.argv)==3))
