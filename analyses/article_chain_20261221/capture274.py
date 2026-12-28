"""Passive two-task replay using the exact frozen intake and masked object keys."""
from base64 import b64encode,b64decode
from pathlib import Path
import sys
import json
import zlib

import capture267b as previous
from capture267b import old, a, HERE, base, check, verify_or_write
from phase_request_paired_history import Answer, PairedHistory, CATALOG

LOCK='445c2087911a249cdebd46f4f9a93713ce6b3834dce543a1ea03049741b730e2'
DEST=HERE/'forecasts274.json'
NAMES=Answer._fields[:-1]


def pins():
    check(a.c.digest(previous.DEST)==LOCK)
    paths=(Path(__file__),Path(previous.__file__),previous.DEST,HERE/'PLAN274.md',
           a.LAB/'phase_request_shared_read.py',a.LAB/'phase_request_paired_history.py',
           HERE/'control274.py')
    return previous.pins()|{f.name:a.c.digest(f) for f in paths}


def model():
    return old.CompletionModel(json.loads(old.p.f.MODEL.read_bytes())),old.format262.table()


def unpack(entry,reference):
    b,n,digest=entry
    raw=zlib.decompress(b64decode(b,validate=True))
    check(a.pin(raw)==digest and len(raw)==n*len(Answer._fields))
    rows=[Answer(*x) for x in zip(*[iter(raw)]*len(Answer._fields),strict=True)]
    for v,y in zip(rows,previous.unpack(reference),strict=True):
        check(v.original==y.baseline and v.chain_only==y.sliding and 0<=v.evidence<32)
        check(all(x in (v.original,8) for x in (v.order,v.both,v.bounded,v.asymmetric)))
        check(all(x in (v.original,v.original|1) for x in (v.symmetric,v.parallel)))
        check(v.both==(8 if y.support and v.evidence&1 else v.original))
    return rows


def replay(rec,i,case,setup):
    mode,_,offset=case.partition('/')
    stream=old.old.inputs(rec,i+int(offset or 0),mode)
    events=iter(e for e in rec['events'] if old.p.direct(e))
    obs=PairedHistory(*setup)
    proofs,keys={},{}
    clients=old.notes(rec['clients'],0,'both')
    note=next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch=[]
        while note is not None and note.received<at:
            batch.append(note)
            note=next(clients,None)
        e=next(events)
        check(q.token==e['request_id'])
        item=keys.setdefault((q.service,e['path']),len(keys)) if q.kind==CATALOG else None
        yield obs.intake(at,q,receipts,item=item,notice=notice,change=change,
                         proof=proofs.get(q.before),notes=tuple(batch))
        result,witness=next(stream)
        proof=obs.close(result,witness,size=e['bytes'],access_source=witness is not None)
        check(not obs.broken)
        if q.before!=result.after:
            proofs.pop(q.before,None)
            proofs[result.after]=proof
    check(next(events,None) is None)


def capture(root):
    stamp=pins()
    setup=model()
    control=json.loads(previous.DEST.read_bytes())
    check(control['pins']==previous.pins())
    runs={}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for case in base.MODES:
            key=f'{i}/{case}'
            answers=list(replay(rec,i,case,setup))
            raw=bytes(x for y in answers for x in y)
            runs[key]=(b64encode(zlib.compress(raw,9)).decode('ascii'),len(answers),a.pin(raw))
            check(unpack(runs[key],control['records'].pop(key))==answers)
    check(not control['records'] and pins()==stamp)
    return dict(pins=stamp,arms=list(NAMES),records=runs,corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
