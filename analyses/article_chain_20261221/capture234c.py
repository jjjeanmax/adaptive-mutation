"""Passive student archive replay. No phase references or release of raw IDs."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib

import capture234 as h
import capture232 as p
from capture234 import HERE,a,check,f,MODES,verify_or_write,DispatchModel,GAP
from phase_request_context_boundary import WithAlias,ReturnAware
from phase_request_worker_history import Receiver

PREV = '8c2fd5c3b58bd39e8e322bb21dc7546ffb7e89af902f438033a2c76582bbf1c9'
OLD = '60d05acdf8ef864e05c07497139de7b0aaea66a4b2d97e85e771a8db1d56af12'
DEST = HERE/'forecasts234c.json'
NAMES = ('original','notice','status_only','late','union')


def pins():
    paths = (Path(__file__),HERE/'PLAN234C.md',a.LAB/'phase_request_context_boundary.py')
    return dict(base=h.pins(),prior=PREV,old=p.pins(),previous=OLD,
                added={x.name:a.c.digest(x) for x in paths})


def encode(raw):
    return [b64encode(zlib.compress(raw,9)).decode('ascii'),len(raw),a.pin(raw)]


def decode(entry,width):
    buf,n,digest = entry
    data = zlib.decompress(b64decode(buf,validate=True))
    check(a.pin(data)==digest and len(data)==n and all(0<x<64 for x in data))
    return list(zip(*[iter(data)]*width,strict=True))


def local(rec,i,mode,model):
    tracker = WithAlias()
    notice = h.alerts(rec,0)
    lanes = {k:Receiver(k,model) for k in (-1,0,1)}
    out = bytearray()
    for at,calls,receipts,results,_ in h.inputs(rec,i,mode,set()):
        seen = None
        if notice is not None and notice[1]<at:
            seen,notice = notice,None
        for item in tracker.issue(at,calls,receipts,notice=seen):
            lane = lanes[item.claimed]
            lane.post(item)
            out.extend(lane.choose(item.call.token,item))
        tracker.close(results)
    return bytes(out)


def replay(stream,i,mode,spec,arm,notice,flip=False):
    model = ReturnAware(spec,status_only=arm=='status_only')
    if arm=='status_only':
        notice = None
    n = sum(row[1] is not None for row in stream)
    loss = iter(a.ARCH.m.losses(n,mode.removeprefix('both_'),i))
    raw = bytearray()
    for at,j,data,status in stream:
        if j is None:
            check(model.returned(at,data^flip,status))
            continue
        if notice is not None and notice[1]<at:
            check(model.tracker.notice(at,*notice))
            notice = None
        verb,svc,kind = data
        missing = next(loss)
        raw.append(model.begin(at,verb,svc,0 if missing else kind)[0])
        check(model.closed(None if missing else status))
    check(not model.tracker.reason and len(raw)==n)
    return bytes(raw)


def capture(root,folder):
    stamp = pins()
    past = json.loads(h.DEST.read_bytes())
    previous = json.loads(p.SEAL.read_bytes())
    check(verify_or_write(h.DEST,past,False)==PREV and past['pins']==h.pins())
    check(verify_or_write(p.SEAL,previous,False)==OLD and previous['pins']==p.pins())
    spec = p.models()
    model = DispatchModel(spec[0])
    records = {}
    for i,rec in enumerate(f.m.source(root)):
        for mode in MODES:
            key = f'{i}/{mode}'
            raw = local(rec,i,mode,model)
            control = h.decode(past['records'][key+'/notice'])
            check(len(raw)==2*len(control))
            if not rec['mutations']:
                check(decode(encode(raw),2)==control)
            records['r08b/'+key] = encode(raw)
    for part in a.PARTS:
        totals = dict.fromkeys(MODES,0)
        for i,rec in enumerate(a.source(folder,part)):
            stream = list(p.timed(rec))
            check(len(rec['mutations'])<=1)
            for mode in MODES:
                key = f'{part}/{i}/{mode}'
                old = bytes(x[2] for x in p.decode(previous['records'][key]))
                totals[mode]+=len(old)
                rows = [old]
                for arm in NAMES[1:4]:
                    alert = h.alerts(rec,GAP if arm=='late' else 0)
                    raw = replay(stream,i,mode,spec,arm,alert)
                    if arm=='notice':
                        check(replay(stream,i,mode,spec,arm,alert,True)==raw)
                    rows.append(raw)
                counts = list(a.ARCH.m.losses(len(old),mode.removeprefix('both_'),i))
                visible = any(status==409 and not lost for status,lost in
                              zip((x[3] for x in stream if x[1] is not None),counts,strict=True))
                if not visible:
                    check(all(row==old for row in rows))
                rows.append(bytes(x|y for x,y in zip(old,rows[1],strict=True)))
                records[key] = encode(bytes(v for row in zip(*rows,strict=True) for v in row))
        check(totals==dict.fromkeys(MODES,a.N[part]))
        print(part,totals,flush=True)
    check(stamp==pins() and len(records)==672)
    return dict(pins=stamp,names=list(NAMES),records=records)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
