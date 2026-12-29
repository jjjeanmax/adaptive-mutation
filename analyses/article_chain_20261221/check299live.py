"""Compare request-time implementation against the fixed 299B calculations."""
import json
from pathlib import Path
import sys
import controls299 as ctrl
import combine299b as b
from combine299b import c, cap, check, HERE, prev
from phase_request_kind_check import KindCheck


def run(stream, baseline, sub, table):
    machine = KindCheck(table)
    seen = set()
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in seen:
            seen.add(change)
            reset = True
        op = sub.get(q.token) if q.kind == 4 else None
        decision = machine.issue(next(baseline),at,q,receipts,changed=reset,subtype=op)
        check(not machine.stopped)
        yield decision
        out,witness,size,source = next(stream)
        machine.close(out,witness,verified=source)
        check(not machine.stopped)
    check(next(baseline,None) is None)


def verify(root=None):
    c.pins()
    model = json.loads(c.MODEL.read_bytes())['tables']
    setup = cap.base.f.model()
    n = 0
    for series in (ctrl.scenarios(),b.logical()):
        for mode,meta,stream,sub,expected in series:
            base = list(c.b.issued(iter(stream),setup))
            current = run(iter(stream),iter(base),sub,model['kind'])
            prior,stopped = prev.project(iter(stream),iter(base))
            other = c.predict(iter(stream),iter(base),sub,model)
            check(not stopped)
            for x,y,(z,_,_) in zip(current,prior,other,strict=True):
                check(x == y[1] | z[2] and x | z[0] == x)
                n += 1
    print(n,'control positions including setup')
    if root is None:
        return
    check(cap.a.c.digest(c.DEST)==b.PIN and cap.a.c.digest(prev.DEST)==b.OLD)
    new = json.loads(c.DEST.read_bytes())
    old = json.loads(prev.DEST.read_bytes())
    n = 0
    for i,rec in enumerate(c.a.ARCH.m.source(root)):
        sub = {e['request_id']:c.subtype(e['path']) for e in rec['events']
               if cap.base.f.t.p.direct(e)}
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            earlier = prev.unpack(old['archive'].pop(key))
            seq = list(c.unpack(new['archive'].pop(key),new['book']))
            out = run(cap.remote(rec,i,mode),(row[0] for row in earlier),sub,model['kind'])
            for x,y,(z,_,_) in zip(out,earlier,seq,strict=True):
                check(x == y[1] | z[2] and x | z[0] == x)
                n += 1
    check(n==298312 and not old['archive'] and not new['archive'])
    print(n,'archive positions')


if __name__=='__main__':
    check(len(sys.argv)<=2)
    verify(Path(sys.argv[1]) if len(sys.argv)==2 else None)
