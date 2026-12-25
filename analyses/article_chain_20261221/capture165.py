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

import capture164b as prior
from capture163 import (HERE, LAB, read, save, digest, check, LIMIT, ALL, r, p,
                        SEAL, SIZES, HEADER, REPLY)
from phase_request_multi import MultiReceiver
from phase_request_sqlite_probe import Native, U, WIDTH

from phase_request_at_service import AtService, encode, acknowledge, FIELD
from phase_request_unpack import Joined, decode
from struct import Struct

SEED = 165301
NAMES = ('raw','trace','before','joined','separate','repeat_raw')
SOURCES = prior.SOURCES
META = Struct('!QQ')
FINISHED = Struct('!Q')


def pins():
    paths = (Path(__file__), HERE/'PLAN165.md', LAB/'phase_request_unpack.py')
    return prior.pins() | {f.name:digest(f) for f in paths}


def worker(pipe, cell, binary):
    models = r.fitted()
    with closing(pipe), closing(Native(binary,cell,executor=True)) as reader:
        for j,(mode,n) in enumerate(((0,256),(1,256),(0,1),(1,1)),1):
            reader.read(mode,j,j,n,clock(),0,bytes(1))
        pipe.send(sha256(binary.read_bytes()).hexdigest())
        epoch = 0
        while packet := pipe.recv_bytes():
            arrived = clock()
            if packet==b'reset':
                epoch += 1
                services = {3: Joined(models), 4: AtService(models)}
                pipe.send_bytes(FINISHED.pack(epoch))
                continue
            mode,gen,first,n,opened,issued,width = HEADER.unpack_from(packet)
            tick,current = META.unpack_from(packet,HEADER.size)
            check(0<epoch==current and mode<len(NAMES) and opened<=arrived)
            base = HEADER.size+META.size
            body = packet[base:base+width*FIELD.size]
            payload = packet[base+width*FIELD.size:]
            check(len(payload)==width and len(body)==width*FIELD.size)
            if mode in (3,4):
                check(not issued and not any(payload))
                service = services[mode]
            if mode==3:
                masks = service.read(gen,tick,body)
                decoded = issued = clock()
                payload = bytes(masks)
            else:
                calls = decode(body)
                decoded = clock()
                if mode==4:
                    masks = service.begin(gen,tick,calls)
                    issued = clock()
                    payload = bytes(masks)
            native_mode = 0 if mode==5 else min(2,mode)
            rows = reader.read(native_mode,gen,first,n,opened,issued,payload)
            pipe.send_bytes(HEADER.pack(mode,gen,first,n,opened,arrived,width)
                            +META.pack(decoded,issued)+payload
                            +b''.join(REPLY.pack(*row) for row in rows))
            if mode in (3,4):
                service.finish(pipe.recv_bytes())
                pipe.send_bytes(FINISHED.pack(gen))
        check(epoch==24)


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
        yield owner
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(pipe,epoch,mode,gen,first,n,obs,tick,calls,links):
    width = len(calls)
    opened = clock()
    masks = obs.begin(tick,calls,complete=True) if mode==2 else bytes(width)
    issued = clock() if mode==2 else 0
    packet = (HEADER.pack(mode,gen,first,n,opened,issued,width)+META.pack(tick,epoch)
              +encode(calls)+bytes(masks))
    sent = clock()
    pipe.send_bytes(packet)
    response = pipe.recv_bytes()
    m,g,a,s,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,a,s,o,w)==(mode,gen,first,n,opened,width))
    decoded,actual = META.unpack_from(response,HEADER.size)
    base = HEADER.size+META.size
    seen = tuple(response[base:base+width])
    if mode not in (3,4):
        check(actual==issued and tuple(masks)==seen)
    rows = list(REPLY.iter_unpack(response[base+width:]))
    before = clock()
    if mode==2:
        check(obs.finish(links) and obs.valid)
    if mode in (3,4):
        pipe.send_bytes(acknowledge(gen,links))
        check(pipe.recv_bytes()==FINISHED.pack(gen))
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=decoded<=before)
    def rel(value):
        return value-opened if value else None
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and decoded<=stamps[0]<=stamps[-1]<=before)
        if 2<=mode<=4:
            check(mask==(seen[j] if present else ALL))
        tape.append([*map(rel,stamps),mask,present])
    return ([*map(rel,(actual,decoded,0,sent,arrived,before,closed))], tape),seen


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
    with pair(binary) as pipe:
        epoch = 0
        for i,run in enumerate(r.b.m.source(root)):
            source = r.b.m.incoming(run)
            lost,*tape = sealed['entries'][f'r08b/{i}']
            expected = r.prior.first.recover(tape,2)[0]
            check(not lost and len(expected)==len(source))
            for n in SIZES:
                epoch += 1
                pipe.send_bytes(b'reset')
                check(pipe.recv_bytes()==FINISHED.pack(epoch))
                receivers = [None,None,MultiReceiver(*model),None,None,None]
                records,offset = [],0
                for tick,items in groupby(r.encoded(source),lambda x:x[0]):
                    g = tuple(items)
                    calls,links = tuple(x[1] for x in g),tuple(x[2] for x in g)
                    order,arms = list(range(len(NAMES))),[None]*len(NAMES)
                    rng.shuffle(order)
                    for mode in order:
                        gen += 1
                        arms[mode],masks = run_group(pipe,epoch,mode,gen,first,n,
                                                     receivers[mode],tick,calls,links)
                        if 2<=mode<=4:
                            check(masks==expected[offset:offset+len(g)])
                        first += len(g)
                    records.append((order,arms))
                    offset += len(g)
                check(offset==len(expected))
                batches[f'{n}/{i}'] = p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==24 and first==73061 and gen==61444 and frozen==pins())
    check(libsum==sha256(binary.read_bytes()).hexdigest())
    return dict(seed=SEED,pins=frozen,forecasts=SEAL,python=sys.version_info[:3],
                sqlite=SOURCES,dll=libsum,batches=batches,names=NAMES)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times165.json').exists())
    save('times165',collect(Path(sys.argv[1])),sys.argv[2:])
