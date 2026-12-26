"""Single local run. Always serve a complete, addressed query. No actuator."""
from contextlib import closing, contextmanager
from hashlib import sha256
from multiprocessing import get_context
from os import environ
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture168t as base
import capture181t as prev
from capture181t import c, a, HERE, check, digest, save, NativeStream
from ingress168 import HEADER, META, FINISHED, REPLY, WIDTH, U
from phase_request_catalog import Catalog, Confirmed, Result, verify

SEED = 182301
LIBRARY = '5ee2418045f1a0f7daa58468cf1d71af5eafe5b4cbab72777a175086046acf53'
SHIFTS = '7bd99c3bd94c788e06d67e37d04a0fdc169c358df837f219bae92edcf1ae6fbe'
NAMES = ('ordinary', 'base', 'partial', 'restored', 'early', 'repeat')
PATHS = (0,1,1,1,2,0)
TRIPLE = Struct('!3Q')
RESULT = Struct('!4Q')
LIVE = (1,2,3,4)
PARENTS = [base.PIN, prev.PIN, SHIFTS]


def pins():
    paths = (Path(__file__),HERE/'PLAN182.md',HERE/'shift182.py',
             c.model.LAB/'phase_request_catalog.c',c.model.LAB/'phase_request_catalog.py')
    return base.pins() | prev.pins() | {v.name:digest(v) for v in paths}


def frozen():
    check(digest(HERE/'shift182.json')==SHIFTS)
    hashes = c.read('shift182')
    check(hashes['pins']['audit']==digest(HERE/'shift182.py'))
    return base.forecasts(),prev.forecasts(),hashes['restored_hashes']


def targets(seals,i,case,lost):
    key = f'r08b/{i}'
    expected = []
    for doc,names,name in ((seals[0],base.c.NAMES,'chosen'),(seals[1],prev.NAMES,'projected')):
        unbound,entries = doc['entries'][key]
        count,*trace = entries[case]
        check(not unbound and count==lost)
        expected.append(sha256(bytes(c.recover(trace,len(names))[names.index(name)])).hexdigest())
    return expected+[seals[2][f'r08b/{case}/{i}']]*2


def worker(conn,shared,binary):
    with closing(conn), closing(Catalog(binary,shared,executor=True)) as db:
        for j,(path,n) in enumerate(((0,256),(1,256),(0,1),(2,1)),1):
            db.packet(path,j,j,n,clock(),1,b'a'*64+bytes(17))
        conn.send_bytes(sha256(binary.read_bytes()).digest())
        epoch = 0
        while packet := conn.recv_bytes():
            arrived = clock()
            if packet == b'reset':
                epoch += 1
                conn.send_bytes(FINISHED.pack(epoch))
                continue
            idx,gen,first,n,opened,empty,width = HEADER.unpack_from(packet)
            tick,current = META.unpack_from(packet,HEADER.size)
            check(0<epoch==current and idx<len(PATHS) and opened<=arrived and not empty)
            body = packet[HEADER.size+META.size:]
            rows,extra = db.packet(PATHS[idx],gen,first,n,opened,width,body)
            results = b''.join(RESULT.pack(gen,r[0],extra[3+width+j],extra[3+2*width+j])
                               for j,r in enumerate(rows))
            conn.send_bytes(HEADER.pack(idx,gen,first,n,opened,arrived,width)
                            + META.pack(tick,current)+TRIPLE.pack(*extra[:3])
                            + bytes(extra[3:3+width])+results+b''.join(REPLY.pack(*r) for r in rows))


@contextmanager
def pair(binary):
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY)
    ctx = get_context('spawn')
    shared = ctx.RawArray(U,WIDTH+6)
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,shared,binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv_bytes().hex()==LIBRARY)
        with closing(Catalog(binary,shared,executor=False)) as writer:
            yield owner,writer
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run(pipe,writer,obs,epoch,idx,gen,first,n,tick,wire,observed,links):
    width = len(observed)
    issued = ready = published = back = 0
    payload = b''
    opened = clock()
    packet = HEADER.pack(idx,gen,first,n,opened,0,width)+META.pack(tick,epoch)+a.c.encode(observed)
    sent = clock()
    pipe.send_bytes(packet)
    if idx in LIVE:
        back = clock()
        if idx==1:
            payload = bytes(v.chosen for v in obs.begin(tick,wire,complete=True))
        elif idx==2:
            payload = obs.issue(tick,wire,observed,complete=True)
        else:
            payload = obs.submit(tick,wire,observed,gen,first,n)
        check(obs.valid and len(payload)==width)
        issued = clock()
        ready = writer.publish(gen,first,opened,issued,tuple(payload))
        published = clock()
    response = pipe.recv_bytes()
    m,g,f,size,o,arrival,w = HEADER.unpack_from(response)
    check((m,g,f,size,o,w)==(idx,gen,first,n,opened,width))
    check(META.unpack_from(response,HEADER.size)==(tick,epoch))
    start = HEADER.size+META.size
    decoded,checked,copied = TRIPLE.unpack_from(response,start)
    at = start+TRIPLE.size
    early = list(response[at:at+width])
    at += width
    stop = at+width*RESULT.size
    received = tuple(Result(*x) for x in RESULT.iter_unpack(response[at:stop]))
    rows = list(REPLY.iter_unpack(response[stop:]))
    before = clock()
    check(len(rows)==len(received)==width and opened<=sent<=arrival<=decoded<=before)
    check(all(verify(x,r,gen,first+j,n) for j,(x,r) in enumerate(zip(observed,received,strict=True))))
    if idx in LIVE:
        ok = obs.commit(links,received) if idx in (3,4) else obs.finish(links)
        check(ok and obs.valid)
    closed = clock()

    def rel(value):
        return value-opened if value else None

    tape = []
    for j,(serial,*times,mask,present) in enumerate(rows):
        check(serial==first+j and decoded<=times[0]<=times[-1]<=before)
        if idx in LIVE:
            check(mask==(payload[j] if present else 63))
        else:
            check(not mask and not present)
        tape.append([*map(rel,times),mask,present])
    extra = None
    if idx==4:
        check(decoded<=checked<=copied<=rows[0][1] and (early==list(payload) or not any(early)))
        extra = (rel(checked),rel(copied),early)
    else:
        check(not checked and not copied and not any(early))
    meta = (issued,decoded,published,sent,arrival,before,closed,ready)
    return (list(map(rel,meta)),tape),rel(back),list(payload),extra,received


def capture(root):
    import _phase_frontier as native
    manifest,seals = pins(),frozen()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_CATALOG']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    check(sha256(Path(native.__file__).read_bytes()).hexdigest()==prev.NATIVE)
    rng,first,gen,epoch = Random(SEED),5,4,0
    batches = {}
    with pair(binary) as (pipe,writer):
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            groups = c.r.batches(raw)
            for mode in c.MODES:
                lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                ref = targets(seals,i,mode,len(lost))
                for n in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    streams = {1:base.c.observer(),2:NativeStream(*c.setup()),
                               3:Confirmed(*c.setup()),4:Confirmed(*c.setup())}
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records,issued = [],{idx:bytearray() for idx in LIVE}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        observed = tuple(x for _,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        order,arms = list(range(len(PATHS))),[None]*len(PATHS)
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            arms[idx] = run(pipe,writer,streams.get(idx),epoch,idx,gen,
                                            first,n,tick,wire,observed,links)
                            if idx in LIVE:
                                issued[idx].extend(arms[idx][2])
                            first += len(items)
                        records.append((order,arms))
                    check([sha256(bytes(issued[k])).hexdigest() for k in LIVE]==ref)
                    check(streams[3].restored==streams[4].restored==len(lost))
                    batches[f'{mode}/{n}/{i}'] = a.c.p.p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==epoch==72 and first==5+6088*36 and gen==4+5120*36)
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                native=prev.NATIVE,batches=batches,names=NAMES,pins=manifest,forecasts=PARENTS)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times182.json').exists())
    save('times182',capture(Path(sys.argv[1])),sys.argv[2:])
