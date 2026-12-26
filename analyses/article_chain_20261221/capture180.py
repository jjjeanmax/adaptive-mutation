"""Randomize two paths and two controls per path on the same passive requests."""
from contextlib import closing
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys
import capture179u as previous
from capture179t import (worker, a, HERE, c, check, digest, save, flatten, FINISHED, PIN,
                         PROJECT, ARMS, forecasts, expected, Compared)
from phase_request_omission_ready import Observer as Prepared

from phase_request_local import admit, execute
from phase_request_sample import Probe

SEED = 180301
EXTRA = 180302


def arrange(rng, local_rng):
    # The subsequence of ordinary arms retains its original random law.
    order = list(ARMS)
    rng.shuffle(order)
    for code in (5, 6):
        order.insert(local_rng.randrange(len(order)+1), code)
    return order


def pins():
    paths = (Path(__file__), HERE/'PLAN180.md', c.model.LAB/'phase_request_local.py')
    return previous.pins() | {v.name:digest(v) for v in paths}


def capture(root):
    manifest,entries = pins(),forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, hashes, local = {}, {}, {}
    local_rng = Random(EXTRA)
    rng,first,gen,epoch = Random(SEED),5,4,0
    cell = worker.get_context('spawn').RawArray(worker.U,worker.WIDTH+6)
    with (worker.pair(binary) as (pipe,writer),
          closing(Probe(binary,cell,executor=True)) as db,
          closing(Probe(binary,cell,executor=False)) as local_writer):
        for j,(mode,n) in enumerate(((0,256),(1,256),(0,1),(1,1)),1):
            db.read(mode,j,j,n,worker.clock(),0,bytes(1))
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            groups = c.r.batches(raw)
            for mode in c.MODES:
                lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                n,ref = expected(entries,i,mode)
                check(n==len(lost) and len(raw)==len(ref))
                for size in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    senders = {1:Compared(Prepared),2:Compared(Prepared)}
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records,extra,issued = [],[],{1:bytearray(),2:bytearray()}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        current = tuple(x for _,x,_ in items)
                        order,arms,back = arrange(rng,local_rng),{},{}
                        for idx in order:
                            gen += 1
                            active = senders.get(idx)
                            if active:
                                active.batch = current
                            if idx in (2,5,6):
                                arms[idx],sent,payload = execute(worker.clock,db,local_writer,
                                    active,gen,first,size,tick,wire,links)
                            else:
                                arm = worker.TRIPLE if active else idx
                                arms[idx],sent,payload = worker.run(pipe,writer,active,epoch,arm,
                                    gen,first,size,tick,wire,links)
                            if active:
                                back[idx] = sent
                                issued[idx].extend(payload)
                            first += len(items)
                        records.append(([j for j in order if j in ARMS],
                                        [arms[j] for j in ARMS],[back[1],back[2]]))
                        extra.append((order,arms[5],arms[6]))
                    check(issued[1]==issued[2]==flatten(ref))
                    key = f'{mode}/{size}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    local[key] = a.c.p.p.coded(extra)
                    hashes[key] = [sha256(issued[j]).hexdigest() for j in (1,2)]
            print('recorded',i+1,flush=True)
    check(epoch==len(batches)==72 and first==5+6088*36 and gen==4+5120*36)
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=worker.LIBRARY,
                batches=batches,local=local,extra=EXTRA,issued_hash=hashes,arms=ARMS,names=PROJECT,pins=manifest,
                forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times180.json').exists())
    save('times180',capture(Path(sys.argv[1])),sys.argv[2:])
