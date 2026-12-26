"""Paired immutable local intake. Both detectors include the current sensor."""
from contextlib import closing
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys
import capture180 as prev
from capture180 import a, check, c, worker, Probe, admit
from capture181 import HERE, digest, save, NAMES, pins as model_pins
from score181 import forecasts, PIN
from phase_request_early import Stream, NativeStream

NATIVE = '813e8418a14d2c46f243ad31bffae8da020a5fcf06ed61c16d91fc8ddeb91cae'
ARMS = (0,1,2,4,5,6)
SEED = 181301


def pins():
    paths = (Path(__file__),HERE/'PLAN181T.md',HERE/'score181.py',
             *(c.model.LAB/n for n in ('phase_request_early.py','phase_request_frontier.c',
                                       'build_phase_frontier.py','phase_request_sqlite_probe.py')))
    return prev.pins() | model_pins() | {v.name:digest(v) for v in paths}


def order(rng):
    seq = list(ARMS)
    rng.shuffle(seq)
    return seq


def execute(db, observer, validate, tick, wire, observed, links, gen, first, n):
    clock = worker.clock
    width = len(wire)
    opened = clock()
    if observer is None:
        validate(wire)
        issued = 0
        payload = bytes(width)
    else:
        payload = observer.issue(tick,wire,observed,complete=True)
        check(observer.valid and len(payload)==width)
        issued = clock()
    submitted = clock()
    rows = db.read(2 if observer else 0,gen,first,n,opened,issued,payload)
    before = clock()
    if observer is not None:
        check(observer.finish(links) and observer.valid)
    closed = clock()
    check(len(rows)==width)
    tape = []
    for j,(serial,*times,mask,present) in enumerate(rows):
        check(serial==first+j and submitted<=times[0]<=times[-1]<=before)
        if observer:
            check(mask==(payload[j] if present else 63))
        else:
            check(not mask and not present)
        tape.append([*(x-opened if x else None for x in times),mask,present])
    return [[issued-opened if issued else None,submitted-opened,before-opened,closed-opened],tape],payload


def capture(root):
    import _phase_frontier as native
    manifest,entries = pins(),forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and sha256(Path(native.__file__).read_bytes()).hexdigest()==NATIVE)
    rng,first,gen = Random(SEED),5,4
    cell = worker.get_context('spawn').RawArray(worker.U,worker.WIDTH+6)
    batches = {}
    with closing(Probe(binary,cell,executor=True)) as db:
        for j,(mode,n) in enumerate(((0,256),(1,256),(0,1),(1,1)),1):
            db.read(mode,j,j,n,worker.clock(),0,bytes(1))
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            groups = c.r.batches(raw)
            for mode in c.MODES:
                lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                skipped,*trace = entries['entries'][f'r08b/{i}'][1][mode]
                ref = bytes(c.recover(trace,len(NAMES))[4])
                check(skipped==len(lost) and len(raw)==len(ref))
                for size in a.SIZES:
                    streams = {1:Stream(*c.setup()),2:NativeStream(*c.setup())}
                    records,issued = [],{1:bytearray(),2:bytearray()}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        current = tuple(x for _,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        seq,arms = order(rng),{}
                        for idx in seq:
                            gen += 1
                            validate = native.admit if idx in (2,5,6) else admit
                            arms[idx],payload = execute(db,streams.get(idx),validate,
                                tick,wire,current,links,gen,first,size)
                            if idx in streams:
                                issued[idx].extend(payload)
                            first += len(items)
                        records.append((seq,[arms[j] for j in ARMS]))
                    check(issued[1]==issued[2]==ref)
                    batches[f'{mode}/{size}/{i}'] = a.c.p.p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==72 and first==5+6088*36 and gen==4+5120*36)
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=worker.LIBRARY,
                native=NATIVE,batches=batches,arms=ARMS,pins=manifest,forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times181.json').exists())
    save('times181',capture(Path(sys.argv[1])),sys.argv[2:])
