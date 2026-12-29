"""Frozen grouped baseline and raw observations only. No truth table in this step."""
from itertools import product
import zlib
from base64 import b64encode,b64decode
from pathlib import Path
import json
import sys
import controls298b as b
from controls298b import cap, check, HERE, d
from phase_request_outcome_history import Note
import phase_request_confirmed_catalog as rule

DEST = HERE/'forecasts298c.json'
MS = 1_000_000


def pins():
    paths = [HERE/'PLAN298C.md',Path(__file__),Path(rule.__file__),b.DEST,Path(b.__file__),
             cap.DEST,Path(cap.__file__)]
    check(cap.a.c.digest(b.DEST)=='2c86985d6f513a37ca3949a4ef695b5e3724c43b22e2ad6ddd0e1314b31d676c')
    check(cap.a.c.digest(cap.DEST)==d.BASE_SHA)
    return {p.name:cap.a.c.digest(p) for p in paths}


def pack(rows):
    raw = bytes(v for row in rows for v in row)
    check(len(raw)==4*len(rows))
    return [len(rows),b64encode(zlib.compress(raw,9)).decode(),cap.a.pin(raw)]


def unpack(item):
    n,block,signature = item
    raw = zlib.decompress(b64decode(block,validate=True))
    check(cap.a.pin(raw)==signature and len(raw)==4*n and 0<min(raw)<=max(raw)<=63)
    return tuple(zip(*[iter(raw)]*4,strict=True))


def project(stream, baseline):
    model = rule.ConfirmedCatalog()
    rows = []
    revoked = set()
    for at,q,receipts,notice,change,batch in stream:
        # A previously delivered change may be repeated by the archive adapter.
        changed = notice is not None
        if change is not None and change not in revoked:
            revoked.add(change)
            changed = True
        mask = next(baseline)
        result = model.issue(mask,at,q,receipts,changed=changed)
        rows.append(result)
        reply,bit,size,source = next(stream)
        model.close(reply,bit,verified=source)
    check(next(baseline,None) is None)
    return rows,int(model.stopped)


def pauses(wait, step, neighbor):
    timeline = [(0,'A',cap.OPEN)]
    if neighbor:
        timeline.extend([(1,'B',cap.OPEN),(2,'B',d.CATALOG if neighbor==1 else d.FORWARD)])
    timeline.extend((wait+j*step,'A',d.CATALOG) for j in range(3))
    keys = {'A':'a','B':'b'}
    receipts = notes = ()
    for i,(start,lane,kind) in enumerate(timeline):
        at = start*MS
        token = str(i)
        before = keys[lane]
        method = 'GET' if kind==d.CATALOG else 'POST'
        yield at,d.Call(token,before,method,0,kind),receipts,None,None,notes
        auth = kind==cap.OPEN
        after = 'id'+before if auth else before
        keys[lane]=after
        yield d.Result(token,after,200,False),True if auth else None,47 if auth else (
            73 if kind==d.CATALOG else 50),auth
        receipts = (d.Seen(token,after,at+1),)
        notes = (Note(token,before,after,at+1,at+1,True),)


def capture(root):
    stamp = pins()
    doc = json.loads(cap.DEST.read_bytes())
    check(doc['arms'][0]=='base')
    archive = {}
    stopped = []
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            baseline = (x[0] for x in cap.unpack(doc['archive'].pop(key)))
            rows,failed = project(cap.remote(rec,i,mode),baseline)
            if failed:
                stopped.append(key)
            archive[key]=pack(rows)
    check(not doc['archive'])
    control = {}
    known = json.loads(b.DEST.read_bytes())
    setup = cap.base.f.model()
    for j,mode in enumerate(b.MODES,4):
        out = []
        for case,saved in zip(b.cases(),known['rows'],strict=True):
            check([case[0],*case[1],case[2]]==saved[:4])
            def stream():
                return b.observations(mode,*case)
            rows,failed = project(stream(),b.issued(stream(),setup))
            check(not failed and [v[0] for v in rows[-5:]]==[v[0] for v in saved[j]])
            out.append(rows[-5:])
        control[mode]=out
    extra = {}
    for trial in product((251,500,1000,5000),(1,125,250,251),range(3)):
        rows,failed = project(pauses(*trial),b.issued(pauses(*trial),setup))
        check(not failed)
        extra['/'.join(map(str,trial))]=rows[-3:]
    check(stamp==pins())
    return dict(pins=stamp,arms=rule.Views._fields,archive=archive,stopped=stopped,
                control=control,pauses=extra)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(cap.verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
