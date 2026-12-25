"""Two-process passive receipt timing for the exact stable forecasts of 167."""
from contextlib import closing, contextmanager
from hashlib import sha256
from multiprocessing import get_context
from os import environ
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import capture165 as p
import capture167 as cap
from capture167 import HERE, MODES, check, digest, read, save, model, Missing, Receiver
from capture165 import (META, HEADER, REPLY, FINISHED, FIELD, SIZES, SOURCES,
                        Native, U, WIDTH, acknowledge, AtService, ALL)
from phase_request_at_service import code
from phase_request_series import Intake, Query
from phase_request_visible_ready import Prepared

PIN = '6b14d40916c44e266dedeb1ced4b509538cec2174a26031feb71da7e7a7fd1d0'
SEED = 167301
NAMES = ('raw', 'direct', 'prepared', 'repeat_raw')


def pins():
    paths = (Path(__file__), HERE / 'PLAN167T.md', model.LAB / 'phase_request_visible_ready.py')
    return p.pins() | cap.pins() | {f.name: digest(f) for f in paths}


def encode(calls):
    parts = []
    check(type(calls) is tuple and 1 <= len(calls) <= WIDTH)
    for c in calls:
        if type(c) is Missing:
            parts.append(FIELD.pack(code(c.request), code(c.before), 0, 0, 2))
        else:
            parts.append(p.encode((c,)))
    return b''.join(parts)


def decode(body):
    check(type(body) is bytes and 0 < len(body) <= WIDTH * FIELD.size and not len(body) % FIELD.size)
    calls = []
    for a, b, host, obj, method in FIELD.iter_unpack(body):
        req, name = a.decode('ascii'), b.decode('ascii')
        code(req)
        code(name)
        if method == 2:
            check(not host and not obj)
            calls.append(Missing(req, name))
        else:
            check(method in (0, 1))
            calls.append(Intake(Query(req, name, obj, ('GET', 'POST')[method]), host))
    return tuple(calls)


class Reader(AtService):
    def __init__(self, models, kind):
        self.receiver = kind(*models)
        self.last = 0
        self.open = False
        self.valid = True


def worker(pipe, cell, binary):
    models = model.fitted()
    with closing(pipe), closing(Native(binary, cell, executor=True)) as db:
        for j, (mode, n) in enumerate(((0,256),(1,256),(0,1),(1,1)), 1):
            db.read(mode, j, j, n, clock(), 0, bytes(1))
        pipe.send(sha256(binary.read_bytes()).hexdigest())
        epoch = 0
        while packet := pipe.recv_bytes():
            arrived = clock()
            if packet == b'reset':
                epoch += 1
                services = {1: Reader(models, Receiver), 2: Reader(models, Prepared)}
                pipe.send_bytes(FINISHED.pack(epoch))
                continue
            mode, gen, first, n, opened, empty, width = HEADER.unpack_from(packet)
            tick, current = META.unpack_from(packet, HEADER.size)
            check(0 < epoch == current and mode < 4 and opened <= arrived and not empty)
            calls = decode(packet[HEADER.size + META.size:])
            decoded = clock()
            check(len(calls) == width)
            if mode in services:
                output = services[mode].begin(gen, tick, calls)
                payload = bytes(v.stable for v in output)
                issued = clock()
            else:
                payload, issued = bytes(width), 0
            rows = db.read(2 if mode in services else 0, gen, first, n, opened, issued, payload)
            pipe.send_bytes(HEADER.pack(mode,gen,first,n,opened,arrived,width)
                            + META.pack(decoded,issued) + payload
                            + b''.join(REPLY.pack(*row) for row in rows))
            if mode in services:
                services[mode].finish(pipe.recv_bytes())
                pipe.send_bytes(FINISHED.pack(gen))
        check(epoch == 72)


@contextmanager
def pair(binary):
    ctx = get_context('spawn')
    cell = ctx.RawArray(U, WIDTH + 6)
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker, args=(peer, cell, binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv() == sha256(binary.read_bytes()).hexdigest())
        yield owner
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode == 0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(pipe, epoch, mode, gen, first, n, tick, calls, links, expected):
    width = len(calls)
    opened = clock()
    packet = HEADER.pack(mode,gen,first,n,opened,0,width) + META.pack(tick,epoch) + encode(calls)
    sent = clock()
    pipe.send_bytes(packet)
    response = pipe.recv_bytes()
    m,g,a,s,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,a,s,o,w) == (mode,gen,first,n,opened,width))
    decoded, issued = META.unpack_from(response, HEADER.size)
    base = HEADER.size + META.size
    seen = tuple(response[base:base+width])
    rows = list(REPLY.iter_unpack(response[base+width:]))
    before = clock()
    if mode in (1,2):
        check(seen == expected and decoded <= issued <= rows[0][1])
        pipe.send_bytes(acknowledge(gen,links))
        check(pipe.recv_bytes() == FINISHED.pack(gen))
    else:
        check(not issued and not any(seen))
    closed = clock()
    check(len(rows) == width and opened <= sent <= arrived <= decoded <= before)
    def rel(value):
        return value-opened if value else None
    tape = []
    for j, (attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt == first+j and decoded <= stamps[0] <= stamps[-1] <= before)
        if mode in (1,2):
            check(mask == (seen[j] if present else ALL))
        tape.append([*map(rel,stamps),mask,present])
    return [*map(rel,(issued,decoded,0,sent,arrived,before,closed))], tape


def collect(root):
    p.p.provenance(root)
    check(digest(HERE / 'sealed167.json') == PIN)
    sealed = read('sealed167')
    check(sealed['pins'] == cap.pins() and tuple(sealed['names']) == cap.NAMES)
    binary = Path(environ['LAB02_LOCAL_PROBE']).resolve(strict=True)
    libsum = sha256(binary.read_bytes()).hexdigest()
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in SOURCES.items()))
    check(libsum == read('times165')['dll'])
    batches, frozen = {}, pins()
    rng, first, gen, epoch = Random(SEED), 5, 4, 0
    with pair(binary) as pipe:
        for i, record in enumerate(model.b.m.source(root)):
            events = model.b.m.incoming(record)
            groups = cap.r.batches(events)
            for case in MODES:
                lost = {j for j,b in enumerate(cap.r.losses(len(events),case,i)) if b}
                count, *trace = sealed['entries'][f'r08b/{i}'][1][case]
                expected = cap.recover(trace,3)[2]
                check(count == len(lost) and len(expected) == len(events))
                for n in SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    check(pipe.recv_bytes() == FINISHED.pack(epoch))
                    records = []
                    for tick, items in groups:
                        calls = tuple(Missing(c.query.request, c.query.before) if j in lost else c
                                      for j,c,_ in items)
                        links = tuple(x[2] for x in items)
                        masks = tuple(expected[x[0]] for x in items)
                        order, arms = list(range(4)), [None]*4
                        rng.shuffle(order)
                        for mode in order:
                            gen += 1
                            arms[mode] = run_group(pipe,epoch,mode,gen,first,n,tick,calls,links,masks)
                            first += len(items)
                        records.append((order, arms))
                    batches[f'{case}/{n}/{i}'] = p.p.coded(records)
            print('recorded', i+1, flush=True)
    check(len(batches) == 72 and first == 5+6088*24 and gen == 4+5120*24 and frozen == pins())
    check(libsum == sha256(binary.read_bytes()).hexdigest())
    return dict(seed=SEED,pins=frozen,forecasts=PIN,python=sys.version_info[:3],
                sqlite=SOURCES,dll=libsum,batches=batches,names=NAMES)


if __name__ == '__main__':
    check(sys.argv[2:] == ['--write'] and not (HERE / 'times167t.json').exists())
    save('times167t', collect(Path(sys.argv[1])), sys.argv[2:])
