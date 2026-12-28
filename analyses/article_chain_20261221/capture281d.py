"""Freeze the same grouped readout on prior routine tasks and the archive."""
from base64 import b64encode
import json
from pathlib import Path
import sys
import zlib

import capture281c as c
from capture281c import a, b, control, f, HERE, check, verify_or_write
from phase_request_scoped_exchange import RepeatedOperation, ScopedExchange

DEST = HERE/'forecasts281d.json'
LOCK = "dbd2c3a8a9ef67b95642e8a2297f5e84131ef859d5b05cfd2d892f0290cf0fd6"


def pins():
    check(a.c.digest(c.DEST)==LOCK)
    paths = (Path(__file__), HERE/'PLAN281D.md', c.DEST,
             a.LAB/'phase_request_scoped_exchange.py')
    return c.pins() | control.pins() | {p.name:a.c.digest(p) for p in paths}


def replay(stream, setup):
    arms = (RepeatedOperation(*setup), ScopedExchange(*setup))
    proofs = ({},{})
    for at,q,receipts,notice,change,batch in stream:
        values = [o.chain(at,q,receipts,notice=notice,change=change,
                          proof=p.get(q.before),notes=batch).grouped
                  for o,p in zip(arms,proofs,strict=True)]
        yield q.method, (*values, int(arms[1].recovered))
        result, witness, size, verified = next(stream)
        for o,p in zip(arms,proofs,strict=True):
            ticket = o.close(result,witness,size=size,access_source=verified)
            check(not o.broken)
            if q.before != result.after:
                p.pop(q.before,None)
                p[result.after] = ticket


def archive(rec, i, mode):
    kept, run, case, _ = b.prepare(rec, i, mode)
    rows = [{k:v[k] for k in ('actual_response_binding','status','time_s')} for v in kept]
    stream = f.observations(dict(events=rec['events'], mutations=rec['mutations'],
                                 clients=rows), run, case)
    for event in stream:
        yield event
        result, witness, size = next(stream)
        yield result, witness, size, witness is not None


def routine(job,cause,step):
    stream = control.inputs(job['events'],cause,step)
    for at,q,receipts in stream:
        yield at,q,receipts,None,None,()
        result,bit = next(stream)
        yield result, bit, None, False


def pack(values):
    data = bytes(x for row in values for x in row)
    entry = (b64encode(zlib.compress(data,9)).decode('ascii'),len(data)//3,a.pin(data))
    check(len(data)%3==0)
    return entry


def unpack(item):
    encoded,n,digest = item
    data = zlib.decompress(f.b64decode(encoded, validate=True))
    check(a.pin(data)==digest and len(data)==n*3)
    for baseline, candidate, active in zip(*[iter(data)]*3,strict=True):
        check(1<=baseline<=63 and 1<=candidate<=63 and active in (0,1))
        check(active or baseline==candidate)
    return data[::3],data[1::3],data[2::3]


def normal(setup):
    earlier = json.loads(control.DEST.read_bytes())['normal']
    jobs = json.loads(control.old.SOURCE.read_bytes())['runs']
    results = {}
    for cause in control.old.CAUSES:
        for step in control.old.STEPS:
            k = f'{cause}/{step}'
            saved = control.unpack(earlier.pop(k), len(control.FIELDS))
            entry = pack(v for job in jobs for method,v in replay(routine(job,cause,step), setup)
                         if method=='GET')
            old,new,used = unpack(entry)
            check(len(old)==675 and old==bytes(v[5] for v in saved))
            results[k] = entry
    check(not earlier)
    return results


def capture(root):
    stamp = pins()
    earlier = json.loads(control.DEST.read_bytes())['records']
    setup = f.model()
    records = {}
    controls = normal(setup)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in b.MODES:
            key = f'{i}/{mode}'
            entry = pack(v for _,v in replay(archive(rec,i,mode),setup))
            before,_,_ = unpack(entry)
            if mode=='clean' or mode.startswith('client/'):
                check(len(before)==earlier[f'{i}/clean'][1])
            records[key] = entry
        for mode in f.trial.MODES:
            k = f'{i}/{mode}'
            saved = control.unpack(earlier.pop(k),4)
            if mode=='clean':
                mask = unpack(records[k])[0]
            else:
                mask = bytes(v[0] for _,v in replay(
                    intact_fields(rec,i,mode), setup))
            check(mask==bytes(v[2] for v in saved))
        print('finished',i,flush=True)
    check(not earlier and len(records)==12*195 and pins()==stamp)
    return dict(pins=stamp,records=records,control=controls,corporate=None,delivery=None)


def intact_fields(rec,i,mode):
    case,off = mode.split('/')
    stream = f.observations(rec,i+int(off),case)
    for event in stream:
        yield event
        result,witness,size = next(stream)
        yield result,witness,size,witness is not None


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)==3))
