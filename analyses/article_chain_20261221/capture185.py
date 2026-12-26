"""Time the same immutable service inputs and the same two forecasts locally.

No parameters, outcomes, or actor types are inferred from the reference log.
The only native target is an in-memory table of synthetic integer values.
"""
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture184t as previous
from capture184t import a,c,HERE,check,digest,save,SEAL,forecasts,Prepared
from phase_request_catalog import Confirmed,Result,verify

SEED = 185301
NAMES = ('control','cell','bound','guard','repeat')
LIVE = (1,2,3)
LIBRARY = 'e63ed308d46464266ad8a943a70e1a558afc70b7f4a4f457b9962564038303c4'
OBJECT = '18aa4a844a73960e92ab518308d1b5447e20b572319b0f5b2eaa27f2a99e1ac5'
HEADER = Struct('<6Q')
RECORD = Struct('<13Q')


def binary_digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pins():
    paths = (Path(__file__),HERE/'PLAN185.md',HERE/'capture184t.py',
             *(c.model.LAB/n for n in ('phase_request_local_catalog.c',
                                       'build_phase_local_catalog.py')))
    return previous.pins() | {v.name:digest(v) for v in paths}


def expected(seals,mode,i):
    raw,test,other=previous.expected(seals,mode,i)
    check(test==other)
    return [raw,raw,test]


def run(native,obs,k,gen,first,n,tick,wire,observed,links):
    # State pointers only. Nothing here reads an observation or its key.
    if obs is None:
        last,tables,recent,seen,closed,objects,past=(None,)*7
        check(k in (0,4))
    else:
        history=obs.obs.model
        check(k in LIVE and obs.valid and history.valid and obs.envelope is None
              and obs.pending is None and obs.last_gen<gen and obs.last_serial<first)
        last,tables,recent=history.last,obs.obs.tables,obs.recent
        seen,closed,objects=history.seen,history.closed,history.objects
        past=obs.history.last if k==3 else None
    mode=k if k!=4 else 0
    opened=clock()
    head,records,results,raw,answer=native.execute(
        wire,observed,tick,last,tables,recent,seen,closed,objects,True,
        mode,gen,first,n,opened,past)
    returned=clock()
    arrival,back,issued,ready,published,decoded=HEADER.unpack(head)
    width=len(observed)
    check(0<width<=8 and len(records)==width*RECORD.size and opened<=arrival<=decoded<=returned)
    values=Struct(f'<{2*width}Q').unpack(results)
    tape,receipts=[],[]

    def rel(t):
        return t-opened if t else None

    for j,(serial,*times,mask,present) in enumerate(RECORD.iter_unpack(records)):
        check(serial==first+j and decoded<=times[0]<=times[-1]<=returned)
        if k in LIVE:
            check(mask==(answer[j] if present else 63))
        else:
            check(not mask and not present)
        r=Result(gen,serial,values[j],values[width+j])
        check(verify(observed[j],r,gen,first+j,n))
        receipts.append(r)
        tape.append([*map(rel,times),mask,present])
    if k in LIVE:
        check(arrival<=back<=issued<=ready<=published<=decoded)
        check(len(answer)==len(raw)==width)
        # Reconstruct the frozen pre-receipt pending state. Confirmed.commit
        # validates every original mask against its independent Python lookup.
        obs.envelope=gen,first,n,observed
        obs.pending=tick,wire,raw,False,observed
        if k==3:
            check(obs.pending_votes is None)
            obs.pending_votes=observed,raw
        else:
            check(raw==answer)
        check(obs.commit(links,tuple(receipts)) and obs.valid)
    else:
        check(raw is None and not answer and not any((back,issued,ready,published)))
    finished=clock()
    # Local hand-off starts at opening. The final component includes
    # decoding the return value, receipt validation and next-group preparation.
    meta=(issued,decoded,published,opened,arrival,returned,finished,ready)
    return (list(map(rel,meta)),tape),rel(back),list(answer),None,tuple(receipts)


def capture(root):
    import _phase_local_catalog as native
    import _phase_frontier as prior
    manifest,seals=pins(),forecasts()
    a.c.p.p.provenance(root)
    binary=Path(native.__file__)
    sqlite=binary.parent.parent/'native164'
    check(binary_digest(binary)==LIBRARY and binary_digest(sqlite/'sqlite164.o')==OBJECT)
    check(all(binary_digest(sqlite/k)==v for k,v in a.SOURCES.items()))
    check(binary_digest(Path(prior.__file__))==previous.worker.prev.NATIVE)
    rng,first,gen=Random(SEED),5,4
    batches={}
    native.start()
    try:
        # Warm each distinct read path with a fresh unrelated observer.
        from phase_request_history import Query
        from phase_request_series import Intake,Link
        x=Intake(Query('a'*32,'b'*32,1,'GET'),1)
        for j,k in enumerate((0,1,2,3),1):
            obs=(None if not k else (Prepared if k==3 else Confirmed)(*c.setup()))
            run(native,obs,k,j,j,256,1,(x,),(x,),(Link('a'*32,'b'*32),))
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw=c.model.b.m.incoming(rec)
            groups=c.r.batches(raw)
            for mode in c.MODES:
                lost={j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                ref=expected(seals,mode,i)
                for n in a.SIZES:
                    streams={k:(Prepared if k==3 else Confirmed)(*c.setup()) for k in LIVE}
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
                        records.append((order,arms))
                    check([sha256(bytes(issued[k])).hexdigest() for k in LIVE]==ref)
                    check(all(streams[k].restored==len(lost) for k in LIVE))
                    batches[f'{mode}/{n}/{i}']=a.c.p.p.coded(records)
            print('recorded',i+1,flush=True)
    finally:
        native.stop()
    check(len(batches)==72 and first==5+6088*30 and gen==4+5120*30)
    check(binary_digest(binary)==LIBRARY and pins()==manifest)
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                object=OBJECT,batches=batches,names=NAMES,pins=manifest,forecasts=SEAL)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times185.json').exists())
    save('times185',capture(Path(sys.argv[1])),sys.argv[2:])
