"""Paired ingress timing, blind to the independent reference intervals."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys

import capture173 as c
import capture171t as driver
import ingress168 as a
from capture168 import HERE, check, digest, read, save

PIN = '80ce2660f5025ce54175e51abc85a5c5fd375464a3111f93838fd383e18a46ff'
SEED = 173301
NAMES = ('raw','base','chosen','repeat_raw')
MODES = (0,2,2,3)  # same transport, publication and single sampling point


def pins():
    return driver.pins() | c.pins() | {'capture173t.py':digest(Path(__file__))}


def forecasts():
    check(digest(HERE/'sealed173.json') == PIN)
    doc = read('sealed173')
    check(doc['parent']==driver.PIN and doc['pins']==c.pins()
          and tuple(doc['names'])==c.NAMES==('base','missing_only','chosen')
          and doc['external']=='unchanged168' and len(doc['entries'])==264)
    return doc


def masks(trace):
    before, _, after = c.recover(trace,3)
    return (before, before, after, before)


def capture(root):
    sources = pins()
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
                    senders = (None, c.c.observer(), c.observer(), None)
                    check(pipe.recv_bytes()==a.FINISHED.pack(epoch))
                    records, submitted = [], []
                    hashes = [sha256(),sha256()]
                    for tick, items in groups:
                        calls = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                      for j,x,_ in items)
                        links = tuple(x[2] for x in items)
                        order, arms, back = list(range(4)), [None]*4, [None,None]
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            offered = tuple(expected[idx][x[0]] for x in items)
                            fingerprint = (None,hashes[idx-1]) if idx in (1,2) else ()
                            arms[idx], sent_return = a.run_group(pipe, writer, senders[idx],
                                epoch, MODES[idx], gen, first, n, tick, calls, links, offered,
                                fingerprint)
                            if idx in (1,2):
                                back[idx-1] = sent_return
                            first += len(items)
                        submitted.append(back)
                        records.append((order, arms))
                    key = f'{case}/{n}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    send_return[key] = a.c.p.p.coded(submitted)
                    issued_hash[key] = [h.hexdigest() for h in hashes]
                    check(issued_hash[key]==[sha256(bytes(expected[j])).hexdigest() for j in (1,2)])
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*24 and gen==4+5120*24)
    check(sha256(binary.read_bytes()).hexdigest()==a.LIBRARY and sources==pins())
    return dict(seed=SEED, python=sys.version_info[:3], sqlite=a.SOURCES, dll=a.LIBRARY,
                batches=batches, send_return=send_return, issued_hash=issued_hash, names=NAMES,
                pins=sources, forecasts=PIN)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times173.json').exists())
    save('times173', capture(Path(sys.argv[1])), sys.argv[2:])
