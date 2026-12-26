"""Observe ordinary and phase-aware service execution without changing clocks."""
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture185 as old
import capture189 as prev
from capture185 import a, c, HERE, check, digest, save, binary_digest, forecasts, Confirmed

SEED = 190301
NAMES = ('control','bound','plain','direct','repeat')
LIVE = (1,3)
LIBRARY = '1a7f23b6e2abb52375dbdd61c9463f4c20a018b2be28f907bb319f58777462af'


def pins():
    paths = (Path(__file__),HERE/'PLAN190.md',HERE/'capture189.py',
             *(c.model.LAB/n for n in ('phase_request_cursor_catalog.c',
                                       'build_phase_cursor_catalog.py')))
    return prev.pins() | {v.name:digest(v) for v in paths}


def expected(seals,mode,i):
    raw = old.expected(seals,mode,i)[0]
    return [raw,raw]


def run(native,obs,k,gen,first,n,tick,wire,observed,links):
    check(k in range(5) and (obs is not None)==(k in LIVE))
    # Exactly the 185 timer, preflight, commit, receipt and history checks.
    return old.run(native[k],obs,2 if k in LIVE else 0,gen,first,n,tick,wire,observed,links)


def capture(root):
    import _phase_local_catalog as legacy
    import _phase_direct_catalog as direct
    import _phase_cursor_catalog as cursor
    import _phase_frontier as prior
    manifest,seals=pins(),forecasts()
    a.c.p.p.provenance(root)
    native=legacy,direct,cursor,cursor,legacy
    libs=[Path(v.__file__) for v in (legacy,direct,cursor)]
    sqlite=libs[0].parent.parent/'native164'
    check(list(map(binary_digest,libs))==[old.LIBRARY,prev.LIBRARY,LIBRARY])
    check(binary_digest(sqlite/'sqlite164.o')==old.OBJECT)
    check(all(binary_digest(sqlite/k)==v for k,v in a.SOURCES.items()))
    check(binary_digest(Path(prior.__file__))==old.previous.worker.prev.NATIVE)
    rng,first,gen=Random(SEED),6,5
    batches={}
    legacy.start()
    try:
        direct.start()
        cursor_started=False
        try:
            cursor.start()
            cursor_started=True
            from phase_request_history import Query
            from phase_request_series import Intake,Link
            x=Intake(Query('a'*32,'b'*32,1,'GET'),1)
            for k in range(5):
                obs=Confirmed(*c.setup()) if k in LIVE else None
                run(native,obs,k,k+1,k+1,256,1,(x,),(x,),(Link('a'*32,'b'*32),))
            for i,rec in enumerate(c.model.b.m.source(root)):
                raw=c.model.b.m.incoming(rec)
                groups=c.r.batches(raw)
                for mode in c.MODES:
                    lost={j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                    ref=expected(seals,mode,i)
                    for n in a.SIZES:
                        streams={k:Confirmed(*c.setup()) for k in LIVE}
                        records,issued=[],{idx:bytearray() for idx in LIVE}
                        for tick,items in groups:
                            wire=tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                       for j,x,_ in items)
                            observed=tuple(x for _,x,_ in items)
                            links=tuple(link for _,_,link in items)
                            order,arms=list(range(len(NAMES))),[None]*len(NAMES)
                            rng.shuffle(order)
                            for k in order:
                                gen+=1
                                arms[k]=run(native,streams.get(k),k,gen,first,n,tick,wire,observed,links)
                                if k in LIVE:
                                    issued[k].extend(arms[k][2])
                                first+=len(items)
                            check(arms[1][2]==arms[3][2])
                            records.append((order,arms))
                        check([sha256(bytes(issued[k])).hexdigest() for k in LIVE]==ref)
                        check(all(streams[k].restored==len(lost) for k in LIVE))
                        batches[f'{mode}/{n}/{i}']=a.c.p.p.coded(records)
                print('recorded',i+1,flush=True)
        finally:
            try:
                if cursor_started:
                    cursor.stop()
            finally:
                direct.stop()
    finally:
        legacy.stop()
    check(len(batches)==72 and first==6+6088*30 and gen==5+5120*30)
    check(list(map(binary_digest,libs))==[old.LIBRARY,prev.LIBRARY,LIBRARY] and pins()==manifest)
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                previous=prev.LIBRARY,legacy=old.LIBRARY,object=old.OBJECT,batches=batches,names=NAMES,
                pins=manifest,forecasts=old.SEAL)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times190.json').exists())
    save('times190',capture(Path(sys.argv[1])),sys.argv[2:])
