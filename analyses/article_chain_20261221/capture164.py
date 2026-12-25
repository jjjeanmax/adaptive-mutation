"""Passive two-process benchmark. Only generated integer reads in SQLite."""
from contextlib import closing,contextmanager
from hashlib import sha256
from itertools import groupby
from multiprocessing import get_context
from os import environ
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import capture163 as prior
from capture163 import (HERE, LAB, read, save, digest, check, LIMIT, ALL, r, p,
                        SEAL, SIZES, HEADER, REPLY)
from phase_request_multi import MultiReceiver
from phase_request_sqlite_probe import Native, U, WIDTH

SEED = 164301
NAMES = ('raw','trace','before','concurrent')
SOURCES = {'sqlite3.c':'d16663a4682aed21b2e595c68d94758b94c1efba655636093cf18f12b4c1df5a',
           'sqlite3.h':'40f64c4288bb9ec835d5f8926bfcbb610e715af625d4041a4d82beaaa3945ed6'}


def pins():
    paths = (Path(__file__), HERE/'PLAN164.md', LAB/'phase_request_sqlite_probe.c',
             LAB/'phase_request_sqlite_probe.py', LAB/'phase_request_multi.py')
    return prior.pins() | {f.name:digest(f) for f in paths}


def worker(pipe, cell, binary):
    with closing(pipe), closing(Native(binary,cell,executor=True)) as reader:
        # Distinct serial numbers, including warm-up, on the two connections.
        for j,(mode,n) in enumerate(((0,256),(1,256),(0,1),(1,1)),1):
            reader.read(mode,j,j,n,clock(),0,bytes(1))
        pipe.send(sha256(binary.read_bytes()).hexdigest())
        while packet := pipe.recv_bytes():
            arrived = clock()
            mode,gen,first,n,opened,issued,width = HEADER.unpack_from(packet)
            payload = packet[HEADER.size:]
            check(mode<4 and len(payload)==width and opened<=arrived)
            rows = reader.read(mode,gen,first,n,opened,issued,payload)
            pipe.send_bytes(HEADER.pack(mode,gen,first,n,opened,arrived,width)
                            +b''.join(REPLY.pack(*row) for row in rows))


@contextmanager
def pair(binary):
    ctx = get_context('spawn')
    cell = ctx.RawArray(U,WIDTH+6)
    owner,peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,cell,binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv()==sha256(binary.read_bytes()).hexdigest())
        with closing(Native(binary,cell,executor=False)) as writer:
            yield owner,writer
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(pipe,writer,mode,gen,first,n,obs,tick,calls,links):
    width = len(calls)
    opened = clock()
    masks = obs.begin(tick,calls,complete=True) if mode==2 else bytes(width)
    issued = clock() if mode==2 else 0
    ready = published = 0
    packet = HEADER.pack(mode,gen,first,n,opened,issued,width)+bytes(masks)
    sent = clock()
    pipe.send_bytes(packet)
    if mode==3:
        masks = obs.begin(tick,calls,complete=True)
        issued = clock()
        ready = writer.publish(gen,first,opened,issued,masks)
        published = clock()
    response = pipe.recv_bytes()
    m,g,a,s,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,a,s,o,w)==(mode,gen,first,n,opened,width))
    rows = list(REPLY.iter_unpack(response[HEADER.size:]))
    before = clock()
    if obs:
        check(obs.finish(links) and obs.valid)
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=before)
    def rel(value):
        return value-opened if value else None
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and arrived<=stamps[0]<=stamps[-1]<=before)
        if obs:
            check(mask==(masks[j] if present else ALL))
        tape.append([*map(rel,stamps),mask,present])
    return ([*map(rel,(issued,ready,published,sent,arrived,before,closed))], tape),masks


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed161.json')==SEAL)
    sealed = read('sealed161')
    check(sealed['model']==digest(HERE/'model161.json') and sealed['names'][0]=='repeat')
    frozen = pins()
    model = r.fitted()
    binary = Path(environ['LAB02_LOCAL_PROBE']).resolve(strict=True)
    libsum = sha256(binary.read_bytes()).hexdigest()
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in SOURCES.items()))
    batches = {}
    rng,first,gen = Random(SEED),5,4
    with pair(binary) as (pipe,writer):
        for i,run in enumerate(r.b.m.source(root)):
            source = r.b.m.incoming(run)
            lost,*tape = sealed['entries'][f'r08b/{i}']
            expected = r.prior.first.recover(tape,2)[0]
            check(not lost and len(expected)==len(source))
            for n in SIZES:
                receivers = [None,None,MultiReceiver(*model),MultiReceiver(*model)]
                records,offset = [],0
                for tick,items in groupby(r.encoded(source),lambda x:x[0]):
                    g = tuple(items)
                    calls,links = tuple(x[1] for x in g),tuple(x[2] for x in g)
                    order,arms = list(range(4)),[None]*4
                    rng.shuffle(order)
                    for mode in order:
                        gen += 1
                        arms[mode],masks = run_group(pipe,writer,mode,gen,first,n,
                                                     receivers[mode],tick,calls,links)
                        if mode>=2:
                            check(masks==expected[offset:offset+len(g)])
                        first += len(g)
                    records.append((order,arms))
                    offset += len(g)
                check(offset==len(expected))
                batches[f'{n}/{i}'] = p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==24 and first==48709 and gen==40964 and frozen==pins())
    check(libsum==sha256(binary.read_bytes()).hexdigest())
    return dict(seed=SEED,pins=frozen,forecasts=SEAL,python=sys.version_info[:3],
                sqlite=SOURCES,dll=libsum,batches=batches,names=NAMES)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times164.json').exists())
    save('times164',collect(Path(sys.argv[1])),sys.argv[2:])
