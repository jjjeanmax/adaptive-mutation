"""Passive two-process timing with the same typed transport in all four arms.

At ingress the sender submits the group first, then computes and publishes
its forecast while the service decodes and runs. The service never waits for
a publication. A missed attempt cannot be repaired by an eventual forecast.
"""
from contextlib import closing, contextmanager
from hashlib import sha256
from multiprocessing import get_context
from os import environ
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import sys

import capture167t as c
from capture167t import (HEADER, META, FINISHED, REPLY, WIDTH, U, Native, SIZES,
                         SOURCES, MODES, Missing, acknowledge, check, model, cap)

NAMES = ('raw', 'service', 'ingress', 'repeat_raw')
LIBRARY = '9b5e23b28de0c227c9f2edb55720f2a5f89b4abddd64fdf24bb7574109de976e'
NATIVE_MODES = (0, 2, 3, 0)


def validate(arm, mode, expected, sent_return=None):
    """Check all times relative to opening. Publication may race execution."""
    import score164
    import score164b
    check(type(mode) is int and mode in range(4))
    check(all(type(x) is int and 1 <= x <= 63 for x in expected))
    (issued, decoded, published, sent, arrived, before, closed, ready), rows = arm
    check(all(type(x) is int for x in (sent, arrived, decoded, before, closed)) and
          0 < len(rows) == len(expected) <= WIDTH and len(rows[0]) == 12 and
          type(rows[0][0]) is int and
          0 <= sent <= arrived <= decoded <= rows[0][0])
    if mode == 2:
        check(type(sent_return) is type(issued) is int and sent <= sent_return <= issued)
        score164.validate(([issued, ready, published, sent, arrived, before, closed], rows),
                          3, expected)
    else:
        check(sent_return is None and ready is published is None)
        score164b.validate(([issued, decoded, None, sent, arrived, before, closed], rows),
                           3 if mode == 1 else 0, expected)


def worker(pipe, cell, binary):
    from capture168 import observer
    with closing(pipe), closing(Native(binary, cell, executor=True)) as db:
        for j, (mode, n) in enumerate(((0,256),(1,256),(0,1),(1,1)), 1):
            db.read(mode, j, j, n, clock(), 0, bytes(1))
        pipe.send_bytes(sha256(binary.read_bytes()).digest())
        epoch = 0
        while packet := pipe.recv_bytes():
            arrived = clock()
            if packet == b'reset':
                epoch += 1
                service = c.Reader((), observer)
                pipe.send_bytes(FINISHED.pack(epoch))
                continue
            mode, gen, first, n, opened, empty, width = HEADER.unpack_from(packet)
            tick, current = META.unpack_from(packet, HEADER.size)
            check(0 < epoch == current and mode < 4 and opened <= arrived and not empty)
            calls = c.decode(packet[HEADER.size + META.size:])
            decoded = clock()
            check(len(calls) == width)
            if mode == 1:
                output = service.begin(gen, tick, calls)
                payload = bytes(v.chosen for v in output)
                issued = clock()
            else:
                payload, issued = bytes(width), 0
            rows = db.read(NATIVE_MODES[mode], gen, first, n, opened, issued, payload)
            pipe.send_bytes(HEADER.pack(mode, gen, first, n, opened, arrived, width)
                            + META.pack(decoded, issued) + payload
                            + b''.join(REPLY.pack(*row) for row in rows))
            if mode == 1:
                service.finish(pipe.recv_bytes())
                pipe.send_bytes(FINISHED.pack(gen))


@contextmanager
def pair(binary):
    check(sha256(binary.read_bytes()).hexdigest() == LIBRARY)
    ctx = get_context('spawn')
    cell = ctx.RawArray(U, WIDTH + 6)
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker, args=(peer, cell, binary))
    child.start()
    peer.close()
    try:
        check(owner.poll(45) and owner.recv_bytes().hex() == LIBRARY)
        with closing(Native(binary, cell, executor=False)) as writer:
            yield owner, writer
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode == 0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_group(pipe, writer, sender, epoch, mode, gen, first, n, tick, calls, links, expected,
              fingerprints):
    width = len(calls)
    issued = ready = published = sent_return = 0
    opened = clock()
    packet = HEADER.pack(mode, gen, first, n, opened, 0, width) + META.pack(tick, epoch) + c.encode(calls)
    sent = clock()
    pipe.send_bytes(packet)
    if mode == 2:
        sent_return = clock()
        output = sender.begin(tick, calls, complete=True)
        check(sender.valid and len(output) == width)
        offered = tuple(v.chosen for v in output)
        issued = clock()
        ready = writer.publish(gen, first, opened, issued, offered)
        published = clock()
    response = pipe.recv_bytes()
    m, g, a, s, o, arrived, w = HEADER.unpack_from(response)
    check((m, g, a, s, o, w) == (mode, gen, first, n, opened, width))
    decoded, local = META.unpack_from(response, HEADER.size)
    base = HEADER.size + META.size
    seen = tuple(response[base:base+width])
    rows = list(REPLY.iter_unpack(response[base+width:]))
    before = clock()
    if mode == 1:
        issued = local
        check(seen == expected and decoded <= issued <= rows[0][1])
        pipe.send_bytes(acknowledge(gen, links))
        check(pipe.recv_bytes() == FINISHED.pack(gen))
    else:
        check(not local and not any(seen))
        if mode == 2:
            check(offered == expected and sender.finish(links) and sender.valid)
    closed = clock()
    check(len(rows) == width and opened <= sent <= arrived <= decoded <= before)
    if mode in (1, 2):
        fingerprints[mode-1].update(bytes(seen if mode == 1 else offered))

    def relative(t):
        return t-opened if t else None

    tape = []
    for j, (attempt, *stamps, mask, present) in enumerate(rows):
        check(attempt == first+j and decoded <= stamps[0] <= stamps[-1] <= before)
        if mode in (1, 2):
            check(mask == (expected[j] if present else c.ALL))
        tape.append([*map(relative, stamps), mask, present])
    times = (issued, decoded, published, sent, arrived, before, closed, ready)
    return (list(map(relative, times)), tape), relative(sent_return)


def collect(root, sealed, seed):
    from capture168 import observer
    c.p.p.provenance(root)
    names = tuple(sealed['names'])
    check(names.count('chosen') == 1 and type(seed) is int)
    binary = Path(environ['LAB02_LOCAL_PROBE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest() == v for k,v in SOURCES.items()))
    batches, send_return, issued_hash = {}, {}, {}
    rng, first, gen, epoch = Random(seed), 5, 4, 0
    with pair(binary) as (pipe, writer):
        for i, record in enumerate(model.b.m.source(root)):
            events = model.b.m.incoming(record)
            groups = cap.r.batches(events)
            unbound, entries = sealed['entries'][f'r08b/{i}']
            check(unbound == 0)
            for case in MODES:
                lost = {j for j,b in enumerate(cap.r.losses(len(events),case,i)) if b}
                count, *trace = entries[case]
                expected = cap.recover(trace, len(names))[names.index('chosen')]
                check(count == len(lost) and len(expected) == len(events))
                for n in SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    sender = observer()
                    check(pipe.recv_bytes() == FINISHED.pack(epoch))
                    records, submitted = [], []
                    fingerprints = [sha256(), sha256()]
                    for tick, items in groups:
                        calls = tuple(Missing(x.query.request, x.query.before) if j in lost else x
                                      for j,x,_ in items)
                        links = tuple(x[2] for x in items)
                        masks = tuple(expected[x[0]] for x in items)
                        order, arms = list(range(4)), [None]*4
                        rng.shuffle(order)
                        for mode in order:
                            gen += 1
                            arms[mode], sent_return = run_group(pipe, writer, sender, epoch,
                                mode, gen, first, n, tick, calls, links, masks, fingerprints)
                            if mode == 2:
                                submitted.append(sent_return)
                            first += len(items)
                        records.append((order, arms))
                    key = f'{case}/{n}/{i}'
                    check(len(submitted) == len(records))
                    batches[key] = c.p.p.coded(records)
                    send_return[key] = c.p.p.coded(submitted)
                    issued_hash[key] = [h.hexdigest() for h in fingerprints]
                    check(issued_hash[key] == [sha256(bytes(expected)).hexdigest()]*2)
            print('recorded', i+1, flush=True)
    check(epoch == len(batches) == 72 and first == 5+6088*24 and gen == 4+5120*24)
    check(sha256(binary.read_bytes()).hexdigest() == LIBRARY)
    return dict(seed=seed, python=sys.version_info[:3], sqlite=SOURCES, dll=LIBRARY,
                batches=batches, send_return=send_return, issued_hash=issued_hash, names=NAMES)
