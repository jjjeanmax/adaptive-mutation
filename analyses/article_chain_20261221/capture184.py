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

import capture182 as previous
from ctypes import c_ubyte
import capture181t as prev
from capture181t import c, a, HERE, check, digest, save
from ingress168 import HEADER, META, FINISHED, REPLY, WIDTH, U
from phase_request_catalog import Confirmed, Result, verify
from phase_request_launch import Launch, Mirror, FRAME

SEED = 184301
LIBRARY = '08f8579820845f9cfd908813ff3e569f53c76e5694f665b6d3f70d714599dec3'
NAMES = ('ordinary', 'restored', 'direct', 'bound', 'direct_control', 'repeat', 'direct_repeat')
DIRECT = (2,3,4,6)
TRIPLE = Struct('!3Q')
RESULT = Struct('!4Q')
LIVE = (1,2,3)
PARENTS = previous.PARENTS
frozen = previous.frozen


def pins():
    paths = (Path(__file__),HERE/'PLAN184.md',
             c.model.LAB/'phase_request_launch.c',c.model.LAB/'phase_request_launch.py')
    return previous.pins() | {v.name:digest(v) for v in paths}


def targets(seals,i,case,lost):
    return [previous.targets(seals,i,case,lost)[-1]]*len(LIVE)


def worker(conn,shared,mirror,binary):
    with closing(conn), closing(Launch(binary,shared,mirror,executor=True)) as db:
        for j,idx in enumerate((0,1,2,3),1):
            t = clock()
            frame = FRAME.pack(idx,j,j,256,t,0,1,0,1)+b'a'*64+bytes(17)
            if idx in DIRECT:
                db.launch(frame,1,clock())
            else:
                db.packet(idx,j,j,256,t,1,frame[FRAME.size:])
        conn.send_bytes(sha256(binary.read_bytes()).digest())
        epoch = 0
        while packet := conn.recv_bytes():
            arrived = clock()
            if packet == b'reset':
                epoch += 1
                conn.send_bytes(FINISHED.pack(epoch))
                continue
            if packet[7] in DIRECT:
                header,rows,extra = db.launch(packet,epoch,arrived)
                idx,gen,first,n,opened,empty,width,tick,current = header
            else:
                idx,gen,first,n,opened,empty,width = HEADER.unpack_from(packet)
                tick,current = META.unpack_from(packet,HEADER.size)
                check(0<epoch==current and idx in (0,1,5) and opened<=arrived and not empty)
                body = packet[HEADER.size+META.size:]
                rows,extra = db.packet(int(idx==1),gen,first,n,opened,width,body)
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
    mirror = ctx.RawArray(c_ubyte,Mirror._length_)
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,shared,mirror,binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv_bytes().hex()==LIBRARY)
        with closing(Launch(binary,shared,mirror,executor=False)) as writer:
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
        payload = obs.submit(tick,wire,observed,gen,first,n)
        check(obs.valid and len(payload)==width)
        issued = clock()
        ready = (writer.publish_bound(packet,issued,payload) if idx==3 else
                 writer.publish(gen,first,opened,issued,tuple(payload)))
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
        ok = obs.commit(links,received)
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
    check(not checked and not copied and not any(early))
    meta = (issued,decoded,published,sent,arrival,before,closed,ready)
    return (list(map(rel,meta)),tape),rel(back),list(payload),extra,received


def capture(root):
    import _phase_frontier as native
    manifest,seals = pins(),frozen()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_LAUNCH']).resolve(strict=True)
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
                    streams = {k:Confirmed(*c.setup()) for k in LIVE}
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records,issued = [],{idx:bytearray() for idx in LIVE}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        observed = tuple(x for _,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        order,arms = list(range(len(NAMES))),[None]*len(NAMES)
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
                    check(all(streams[k].restored==len(lost) for k in LIVE))
                    batches[f'{mode}/{n}/{i}'] = a.c.p.p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==epoch==72 and first==5+6088*42 and gen==4+5120*42)
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                native=prev.NATIVE,batches=batches,names=NAMES,pins=manifest,forecasts=PARENTS)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times184.json').exists())
    save('times184',capture(Path(sys.argv[1])),sys.argv[2:])
