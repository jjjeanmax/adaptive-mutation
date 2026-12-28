"""Freeze object equality proposals, with no phase labels in the intake."""
from pathlib import Path
from base64 import b64decode
from itertools import product
import sys
import zlib

import capture289 as prior
from capture289 import HERE, a, b, base, check, m, old, verify_or_write
from phase_catalogue_prefix import (CataloguePrefix, CATALOG, OPEN, Call, Result,
                                    DESCRIBE, resolve)
from phase_request_arrival import Seen
from phase_request_outcome_history import Note
from phase_registration_guard import RegistrationGuard


DEST = HERE/'forecasts290.json'
SHAPES = ('distinct','same','missing')


def pins():
    paths = (Path(__file__),HERE/'PLAN290.md',a.LAB/'phase_catalogue_prefix.py',prior.DEST)
    return prior.pins() | {p.name:a.c.digest(p) for p in paths}


def unpack(entry):
    data,n,sha = entry
    values = zlib.decompress(b64decode(data,validate=True))
    check(a.pin(values)==sha and len(values)==n and set(values)<={0,2,8})
    return values


def intake(stream, tree, items=None):
    observer = CataloguePrefix(tree)
    for at,q,_,notice,*_ in stream:
        item = next(items) if items is not None else None
        if q.kind!=CATALOG:
            item = None
        yield observer.begin(at,q,item,changed=notice is not None)
        result,witness,size,verified = next(stream)
        observer.close(result,witness,checked=verified)
    check(items is None or next(items,False) is False)


def keys(rec):
    # The observer receives only a local equality key for a known child request.
    ids = {}
    for e in rec['events']:
        if not m.f.t.p.direct(e):
            continue
        path = e['path']
        child = e['method']=='GET' and path.startswith('/items/') and path.count('/')==2
        yield ids.setdefault(path,str(len(ids))) if child else None


def routine(kind,n,step):
    # Honest availability checks on changing entries, or routine reads after
    # a temporarily rejected registration. Numerical data only.
    if kind=='monitor':
        calls = [(DESCRIBE,200),(DESCRIBE,200)] + [(CATALOG,401),(DESCRIBE,200)]*n
    else:
        calls = [(OPEN,401)]*n + [(OPEN,200)] + [(CATALOG,200)]*12
    before = 'a'
    for j,(k,status) in enumerate(calls):
        call = Call('r'+str(j),before,'POST' if k==OPEN else 'GET',
                    int(k==CATALOG or kind=='retry'),k)
        if k==OPEN and status==200:
            before = 'b'
        yield (j+1)*step*1_000_000,call,Result(call.token,before,status,False)


def control(kind,n,step,loss,shape,setup):
    live = RegistrationGuard(*setup)
    observer = CataloguePrefix(setup[0])
    sender = m.c.Sender('opening')
    packets = ()
    calls = list(routine(kind,n,step))
    after = []
    for j,(at,q,res) in enumerate(calls):
        item = None if q.kind!=CATALOG or shape=='missing' else ('one' if shape=='same' else str(j))
        before = live.begin(at,q,packets)
        signal = observer.begin(at,q,item)
        # 288A is recovered independently from exactly the same stream below.
        after.append((before,signal))
        verified = q.kind==OPEN
        witness = res.status==200 if verified else None
        live.close(res,witness,access_source=verified)
        check(not live.broken)
        observer.close(res,witness,checked=verified)
        envelope = sender.send(Note(q.token,q.before,res.after,at+1,at+1,res.status==200))
        packets = (envelope,) if keep(loss,j,q) else ()
    def stream():
        batch,receipts = (),()
        for j,(at,q,res) in enumerate(calls):
            yield at,q,receipts,None,None,batch
            yield res,res.status==200 if q.kind==OPEN else None,None,q.kind==OPEN
            batch = (Note(q.token,q.before,res.after,at+1,at+1,res.status==200),) if keep(loss,j,q) else ()
            receipts = tuple(Seen(x.token,x.after,x.returned) for x in batch)
    sent = m.c.encoded((Note(q.token,q.before,r.after,t+1,t+1,r.status==200)
                        for t,q,r in calls),'opening')
    copy,_ = m.c.compare(stream(),sent,'opening',setup)
    return [[before,resolve(before,copied,e)] for (_,q,_),(before,e),copied
            in zip(calls,after,copy,strict=True) if q.method=='GET']


def keep(loss,index,q):
    return {'intact':True,'first':index>0,'silent':False,
            'burst':index>=5 and q.method!='POST'}[loss]


def capture(root):
    stamp = pins()
    setup = m.f.model()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        computed = {}
        for mode in b.MODES:
            _,run,case,_ = b.prepare(rec,i,mode)
            identity = ('clean',i) if case=='clean' else (case,run)
            if identity not in computed:
                computed[identity] = m.pack(bytes(intake(base.archive(rec,i,mode),setup[0],keys(rec))))
            records[f'{i}/{mode}'] = computed[identity]
        check(len(computed)==49)
    check(len(records)==12*195)
    total = 0
    for args in product(old.PATTERNS,old.OPTIONS,(0,1),old.STEPS,(2,4,8,16,32)):
        flags = list(intake(old.routine(*args),setup[0]))
        check(len(flags)==2*args[-1] and not any(flags))
        total += len(flags)
    controls = {}
    for args in product(('monitor','retry'),(2,4,8,16),old.STEPS,
                        ('intact','first','silent','burst'),SHAPES):
        controls['/'.join(map(str,args))] = control(*args,setup)
    check(len(controls)==480 and pins()==stamp)
    return dict(pins=stamp, flags=records, controls=controls, prior_monitor_unchanged=total,
                corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)>2))
