"""Provisional receipt followed by a fresh in-statement observation. Only local, passive integer reads."""
from contextlib import closing, contextmanager
from hashlib import sha256
from multiprocessing import get_context
from os import environ
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import parity172
import capture173t as previous
from capture173t import c, a, HERE, check, digest, read, save, PIN, forecasts
from ingress168 import HEADER, META, FINISHED, REPLY, WIDTH, U
from phase_request_admission import Admission
from struct import Struct

SEED = 175301
LIBRARY = '6c77b59ef53d2724d9f9260cdea4afd7450c562328696dd4f1204f4bbcccec5e'
NAMES = ('py_raw','python','py_repeat','raw','direct','early','repeat')
OBSERVERS = (1,4,5)
CONTROLS = (0,2,3,6)
LAB = c.model.LAB
STAMP = Struct('!QQQ')


def pins():
    paths = (Path(__file__), HERE/'PLAN175.md', HERE/'ingress168.py',
             LAB/'phase_request_sqlite_probe.c',LAB/'phase_request_sqlite_probe.py',
             LAB/'phase_request_admission.py',LAB/'phase_request_admission.c')
    return previous.pins() | parity172.pins() | {p.name:digest(p) for p in paths}


def worker(pipe, cell, binary):
    with closing(pipe), closing(Admission(binary, cell, executor=True)) as db:
        for j,(mode,n) in enumerate(((0,256),(1,256),(0,1),(1,1)),1):
            db.read(mode,j,j,n,clock(),0,bytes(1))
        pipe.send_bytes(sha256(binary.read_bytes()).digest())
        epoch = 0
        while packet := pipe.recv_bytes():
            arrived = clock()
            if packet == b'reset':
                epoch += 1
                pipe.send_bytes(FINISHED.pack(epoch))
                continue
            idx,gen,first,n,opened,empty,width = HEADER.unpack_from(packet)
            tick,current = META.unpack_from(packet,HEADER.size)
            check(0 < epoch == current and idx < len(NAMES) and opened <= arrived and not empty)
            body = packet[HEADER.size + META.size:]
            if idx<3:
                calls = a.c.decode(body)
                decoded = clock()
                check(len(calls)==width)
                rows = db.read(3 if idx==1 else 0,gen,first,n,opened,0,bytes(width))
                early = [decoded,0,0]+[0]*width
            else:
                mode = 1 if idx==4 else 2 if idx==5 else 0
                rows,early = db.packet(mode,gen,first,n,opened,width,body)
            pipe.send_bytes(HEADER.pack(idx,gen,first,n,opened,arrived,width)
                            + STAMP.pack(*early[:3]) + bytes(early[3:])
                            + b''.join(REPLY.pack(*r) for r in rows))


@contextmanager
def pair(binary):
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY)
    ctx = get_context('spawn')
    cell = ctx.RawArray(U,WIDTH+6)
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,cell,binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv_bytes().hex()==LIBRARY)
        with closing(Admission(binary, cell, executor=False)) as writer:
            yield owner,writer
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run(pipe, writer, sender, epoch, idx, gen, first, n, tick, calls, links):
    width = len(calls)
    issued = ready = published = back = 0
    payload = None
    opened = clock()
    packet = HEADER.pack(idx,gen,first,n,opened,0,width)+META.pack(tick,epoch)+a.c.encode(calls)
    sent = clock()
    pipe.send_bytes(packet)
    if sender is not None:
        back = clock()
        output = sender.begin(tick,calls,complete=True)
        check(sender.valid and len(output)==width)
        masks = tuple(v.chosen for v in output)
        issued = clock()
        ready = writer.publish(gen,first,opened,issued,masks)
        published = clock()
    response = pipe.recv_bytes()
    m,g,f,size,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,f,size,o,w)==(idx,gen,first,n,opened,width))
    decoded,start,copied = STAMP.unpack_from(response,HEADER.size)
    at = HEADER.size+STAMP.size
    early = list(response[at:at+width])
    rows = list(REPLY.iter_unpack(response[at+width:]))
    before = clock()
    if sender is not None:
        check(sender.finish(links) and sender.valid)
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=decoded<=before)
    if sender is not None:
        payload = bytes(masks)
    def relative(t):
        return t-opened if t else None
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and decoded<=stamps[0]<=stamps[-1]<=before)
        if idx in OBSERVERS:
            check(mask==(payload[j] if present else 63))
        else:
            check(not mask and not present)
        tape.append([*map(relative,stamps),mask,present])
    meta = (issued,decoded,published,sent,arrived,before,closed,ready)
    extra = None
    if idx==5:
        check(decoded<=start<=copied<=rows[0][1] and (early==list(payload) or not any(early)))
        extra = (relative(start),relative(copied),early)
    else:
        check(not start and not copied and not any(early))
    return (list(map(relative,meta)),tape), relative(back), payload, extra


def capture(root):
    sources = pins()
    sealed = forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_ADMISSION']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, hashes = {}, {}
    rng, first, gen, epoch = Random(SEED),5,4,0
    with pair(binary) as (pipe,writer):
        for i, record in enumerate(c.model.b.m.source(root)):
            events = c.model.b.m.incoming(record)
            groups = c.c.r.batches(events)
            unbound, entries = sealed['entries'][f'r08b/{i}']
            check(not unbound)
            for case in c.MODES:
                lost = {j for j,b in enumerate(c.c.r.losses(len(events),case,i)) if b}
                count,*trace = entries[case]
                check(count==len(lost))
                for n in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    senders = {k:parity172.observer() for k in OBSERVERS}
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records = []
                    received = [bytearray() for _ in OBSERVERS]
                    for tick, items in groups:
                        calls = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                      for j,x,_ in items)
                        links = tuple(x[2] for x in items)
                        order, arms, back = list(range(7)), [None]*7, [None]*3
                        early = None
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            arms[idx],sent,payload,extra = run(pipe, writer, senders.get(idx), epoch,
                                idx,gen,first,n,tick,calls,links)
                            if idx in OBSERVERS:
                                p = OBSERVERS.index(idx)
                                back[p] = sent
                                received[p].extend(payload)
                            if idx==5:
                                early = extra
                            first += len(items)
                        records.append((order,arms,back,early))
                    check(tuple(received)==(bytes(c.recover(trace,3)[0]),)*3)
                    key = f'{case}/{n}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    hashes[key] = [sha256(v).hexdigest() for v in received]
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*42 and gen==4+5120*42)
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY and sources==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                batches=batches,issued_hash=hashes,names=NAMES,pins=sources,forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times175.json').exists())
    save('times175',capture(Path(sys.argv[1])),sys.argv[2:])
