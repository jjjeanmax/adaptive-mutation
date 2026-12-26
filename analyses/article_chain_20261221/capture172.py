"""Paired ingress timing, blind to the independent reference intervals."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys

import parity172 as parity
from capture171t import c, a, HERE, check, digest, read, save, PIN, forecasts

SEED = 172301
NAMES = ('raw','base','compiled','chosen','repeat_raw')
MODES = (0,2,2,2,3)
OBSERVERS = (1,2,3)


def pins():
    paths = (Path(__file__), HERE/'parity172.json')
    return parity.pins() | {p.name:digest(p) for p in paths}


def masks(trace):
    before, _, after = c.recover(trace,3)
    return (before, before, before, after, before)


def capture(root):
    sources = pins()
    previous = read('parity172')
    check(previous['pins']==parity.pins() and previous['comparison']==PIN
          and previous['base']==parity.original.PIN and len(previous['sums'])==792)
    sealed = forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_PROBE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, send_return, issued_hash = {}, {}, {}
    rng, first, gen, epoch = Random(SEED), 5, 4, 0
    with a.pair(binary) as (pipe, writer):
        for i, record in enumerate(c.model.b.m.source(root)):
            events = c.model.b.m.incoming(record)
            groups = c.c.r.batches(events)
            unbound, entries = sealed['entries'][f'r08b/{i}']
            check(unbound==0)
            for case in c.MODES:
                lost = {j for j,b in enumerate(c.c.r.losses(len(events),case,i)) if b}
                count, *trace = entries[case]
                expected = masks(trace)
                check(count==len(lost) and all(len(e)==len(events) for e in expected))
                for n in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    senders = (None, c.c.observer(), parity.observer(), c.observer(), None)
                    check(pipe.recv_bytes()==a.FINISHED.pack(epoch))
                    records, submitted = [], []
                    hashes = [sha256() for _ in OBSERVERS]
                    for tick, items in groups:
                        calls = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                      for j,x,_ in items)
                        links = tuple(x[2] for x in items)
                        order, arms, back = list(range(5)), [None]*5, [None]*3
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            offered = tuple(expected[idx][x[0]] for x in items)
                            fingerprint = (None,hashes[idx-1]) if idx in OBSERVERS else ()
                            arms[idx], sent_return = a.run_group(pipe, writer, senders[idx],
                                epoch, MODES[idx], gen, first, n, tick, calls, links, offered,
                                fingerprint)
                            if idx in OBSERVERS:
                                back[idx-1] = sent_return
                            first += len(items)
                        submitted.append(back)
                        records.append((order, arms))
                    key = f'{case}/{n}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    send_return[key] = a.c.p.p.coded(submitted)
                    issued_hash[key] = [h.hexdigest() for h in hashes]
                    check(issued_hash[key]==[sha256(bytes(expected[j])).hexdigest() for j in OBSERVERS])
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*30 and gen==4+5120*30)
    check(sha256(binary.read_bytes()).hexdigest()==a.LIBRARY and sources==pins())
    return dict(seed=SEED, python=sys.version_info[:3], sqlite=a.SOURCES, dll=a.LIBRARY,
                batches=batches, send_return=send_return, issued_hash=issued_hash, names=NAMES,
                pins=sources, forecasts=PIN)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times172.json').exists())
    save('times172', capture(Path(sys.argv[1])), sys.argv[2:])
