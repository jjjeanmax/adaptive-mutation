"""One receipt for three phase sets. Only local, passive integer reads."""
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
from phase_request_sample import Probe, flatten, split, UNKNOWN

SEED = 174301
LIBRARY = 'd3b4a924a102f994c81bf439270a6e925dbf784a96bc1ddc365486ce7ca8e877'
NAMES = ('raw','standard','compact','simultaneous','repeat_raw')
MODES = (0,3,3,4,0)
TRIPLE = 3
OBSERVERS = (1,2,3)
PROJECT = ('standard','compact','base','missing_only','chosen')
LAB = c.model.LAB


def pins():
    paths = (Path(__file__), HERE/'PLAN174.md', HERE/'ingress168.py',
             LAB/'phase_request_sample.py', LAB/'phase_request_sample.c')
    return previous.pins() | parity172.pins() | {p.name:digest(p) for p in paths}


def worker(pipe, cell, binary):
    with closing(pipe), closing(Probe(binary, cell, executor=True)) as db:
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
            check(0 < epoch == current and idx < len(MODES) and opened <= arrived and not empty)
            calls = a.c.decode(packet[HEADER.size + META.size:])
            decoded = clock()
            check(len(calls)==width)
            rows = db.read(MODES[idx],gen,first,n,opened,0,bytes(width))
            pipe.send_bytes(HEADER.pack(idx,gen,first,n,opened,arrived,width)
                            + META.pack(decoded,tick) + b''.join(REPLY.pack(*r) for r in rows))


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
        with closing(Probe(binary, cell, executor=False)) as writer:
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
        if idx==TRIPLE:
            payload = flatten(output)
            issued = clock()
            ready = writer.commit(gen,first,opened,issued,width,payload,triple=True)
        else:
            masks = tuple(v.chosen for v in output)
            issued = clock()
            if idx==1:
                ready = writer.publish(gen,first,opened,issued,masks)
            else:
                ready = writer.commit(gen,first,opened,issued,width,bytes(masks),triple=False)
        published = clock()
    response = pipe.recv_bytes()
    m,g,f,size,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,f,size,o,w)==(idx,gen,first,n,opened,width))
    decoded,time = META.unpack_from(response,HEADER.size)
    check(time==tick)
    rows = list(REPLY.iter_unpack(response[HEADER.size+META.size:]))
    before = clock()
    if sender is not None:
        check(sender.finish(links) and sender.valid)
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=decoded<=before)
    if idx in (1,2):
        check(all(type(z) is int and 1<=z<=63 for z in masks))
        payload = bytes(masks)
    def relative(t):
        return t-opened if t else None
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and decoded<=stamps[0]<=stamps[-1]<=before)
        if idx==TRIPLE:
            check(split(mask)==tuple(payload[3*j:3*j+3]) if present else mask==UNKNOWN)
        elif idx in (1,2):
            check(mask==(payload[j] if present else 63))
        else:
            check(not mask and not present)
        tape.append([*map(relative,stamps),mask,present])
    meta = (issued,decoded,published,sent,arrived,before,closed,ready)
    return (list(map(relative,meta)),tape), relative(back), payload


def expected(trace):
    base, missing, chosen = c.recover(trace,3)
    return bytes(base),bytes(base),flatten(tuple(zip(base,missing,chosen,strict=True)))


def capture(root):
    sources = pins()
    sealed = forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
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
                    senders = (None,parity172.observer(),parity172.observer(),c.observer(),None)
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records = []
                    received = [bytearray() for _ in OBSERVERS]
                    for tick, items in groups:
                        calls = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                      for j,x,_ in items)
                        links = tuple(x[2] for x in items)
                        order, arms, back = list(range(5)), [None]*5, [None]*3
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            arms[idx],sent,payload = run(pipe, writer, senders[idx], epoch,
                                idx,gen,first,n,tick,calls,links)
                            if idx in OBSERVERS:
                                back[idx-1] = sent
                                received[idx-1].extend(payload)
                            first += len(items)
                        records.append((order,arms,back))
                    check(tuple(received)==expected(trace))
                    key = f'{case}/{n}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    hashes[key] = [sha256(v).hexdigest() for v in received]
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*30 and gen==4+5120*30)
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY and sources==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                batches=batches,issued_hash=hashes,names=NAMES,pins=sources,forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times174.json').exists())
    save('times174',capture(Path(sys.argv[1])),sys.argv[2:])
