"""Time three local passive projections at one nonwaiting SQLite receipt."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import capture174 as worker
import capture176 as archive
from capture174 import HEADER, META, FINISHED, REPLY, LIBRARY, UNKNOWN, a, flatten, split
from capture176 import HERE, c, check, digest, save, Observer, Partial, project, singleton

SEED = 176301
PIN = 'a126d4dfb5763db5ce78e2e236d987e8b67376546d5a41386e48b3c7ee6483c8'
ARMS = (0, 3, 4)
PROJECT = ('base', 'service', 'both')


def pins():
    paths = (Path(__file__), HERE/'PLAN176T.md', HERE/'capture174.py')
    return worker.pins() | archive.pins() | {p.name: digest(p) for p in paths}


def forecasts():
    check(digest(HERE/'sealed176.json') == PIN)
    doc = c.read('sealed176')
    check(doc['parent'] == archive.PIN and doc['pins'] == archive.pins()
          and tuple(doc['names']) == archive.NAMES)
    return doc


def expected(trace):
    base, _, _, service, both, _, _, _ = c.recover(trace, len(archive.NAMES))
    return tuple((b, singleton(s) if b == 63 else b, singleton(m) if b == 63 else b)
                 for b, s, m in zip(base, service, both, strict=True))


def fields(items, lost):
    wire, observer = [], []
    for j, x, _ in items:
        if j in lost:
            wire.append(c.Missing(x.query.request, x.query.before))
            observer.append(Partial(x.query.request, x.query.before, x.query.method, x.service))
        else:
            wire.append(x)
            observer.append(x)
    return tuple(wire), tuple(observer)


def offer(sender, tick, calls):
    output = sender.begin(tick, calls, complete=True)
    check(sender.valid and len(output) == len(calls))
    triples = []
    for x, v in zip(calls, output, strict=True):
        service = v.base
        if type(x) is Partial:
            service = singleton(project(sender.ready.get(x.before), tick, service=x.service))
        triples.append((v.base, service, v.chosen))
    return flatten(tuple(triples))


def run(pipe, writer, sender, epoch, gen, first, n, tick, wire, calls, links):
    width = len(wire)
    idx = worker.TRIPLE
    opened = clock()
    packet = HEADER.pack(idx,gen,first,n,opened,0,width)+META.pack(tick,epoch)+a.c.encode(wire)
    sent = clock()
    pipe.send_bytes(packet)
    back = clock()
    payload = offer(sender, tick, calls)
    issued = clock()
    ready = writer.commit(gen,first,opened,issued,width,payload,triple=True)
    published = clock()
    response = pipe.recv_bytes()
    m,g,f,size,o,arrived,w = HEADER.unpack_from(response)
    check((m,g,f,size,o,w)==(idx,gen,first,n,opened,width))
    decoded,time = META.unpack_from(response,HEADER.size)
    check(time==tick)
    rows = list(REPLY.iter_unpack(response[HEADER.size+META.size:]))
    before = clock()
    check(sender.finish(links) and sender.valid)
    closed = clock()
    check(len(rows)==width and opened<=sent<=arrived<=decoded<=before)
    tape = []
    for j,(attempt,*stamps,mask,present) in enumerate(rows):
        check(attempt==first+j and decoded<=stamps[0]<=stamps[-1]<=before)
        check(split(mask)==tuple(payload[3*j:3*j+3]) if present else mask==UNKNOWN)
        tape.append([*(t-opened for t in stamps),mask,present])
    meta = (issued,decoded,published,sent,arrived,before,closed,ready)
    return ([v-opened for v in meta], tape), back-opened, payload


def capture(root):
    sources, sealed = pins(), forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, hashes = {}, {}
    rng, first, gen, epoch = Random(SEED),5,4,0
    with worker.pair(binary) as (pipe, writer):
        for i, record in enumerate(c.model.b.m.source(root)):
            events = c.model.b.m.incoming(record)
            groups = c.r.batches(events)
            unbound, entries = sealed['entries'][f'r08b/{i}']
            check(not unbound)
            for case in c.MODES:
                lost = {j for j,b in enumerate(c.r.losses(len(events),case,i)) if b}
                count, *trace = entries[case]
                check(count==len(lost))
                for n in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    sender = Observer(*c.setup())
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records, issued = [], bytearray()
                    for tick, items in groups:
                        wire, calls = fields(items, lost)
                        links = tuple(x[2] for x in items)
                        order, arms, back = list(ARMS), {}, None
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            if idx == worker.TRIPLE:
                                arms[idx], back, payload = run(pipe, writer, sender, epoch,
                                    gen, first, n, tick, wire, calls, links)
                                issued.extend(payload)
                            else:
                                arms[idx], _, _ = worker.run(pipe, writer, None, epoch,
                                    idx, gen, first, n, tick, wire, links)
                            first += len(items)
                        records.append((order,[arms[j] for j in ARMS],back))
                    check(issued == flatten(expected(trace)))
                    key = f'{case}/{n}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    hashes[key] = sha256(issued).hexdigest()
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*18 and gen==4+5120*18)
    check(sha256(binary.read_bytes()).hexdigest()==LIBRARY and sources==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=LIBRARY,
                batches=batches,issued_hash=hashes,arms=ARMS,names=PROJECT,pins=sources,forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times176.json').exists())
    save('times176',capture(Path(sys.argv[1])),sys.argv[2:])
