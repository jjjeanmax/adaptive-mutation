"""Record live times with closed-group lookup and direct sensitivity checks."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys
import capture179t as previous
from capture179t import (worker, a, HERE, c, check, digest, save, flatten, FINISHED, PIN,
                         PROJECT, ARMS, forecasts, expected, Compared, Lazy)
from phase_request_omission_ready import Observer as Prepared

SEED = 179302


def pins():
    paths = (Path(__file__), HERE/'PLAN179U.md', c.model.LAB/'phase_request_omission_ready.py')
    return previous.pins() | {v.name:digest(v) for v in paths}


def capture(root):
    manifest,entries = pins(),forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, hashes = {}, {}
    rng,first,gen,epoch = Random(SEED),5,4,0
    with worker.pair(binary) as (pipe,writer):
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
                    senders = {1:Compared(Lazy),2:Compared(Prepared)}
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records,issued = [],{1:bytearray(),2:bytearray()}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        current = tuple(x for _,x,_ in items)
                        order,arms,back = list(ARMS),{},{}
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            active = senders.get(idx)
                            if active:
                                active.batch = current
                            arm = worker.TRIPLE if active else idx
                            arms[idx],sent,payload = worker.run(pipe,writer,active,epoch,arm,
                                gen,first,size,tick,wire,links)
                            if active:
                                back[idx] = sent
                                issued[idx].extend(payload)
                            first += len(items)
                        records.append((order,[arms[j] for j in ARMS],[back[1],back[2]]))
                    check(issued[1]==issued[2]==flatten(ref))
                    key = f'{mode}/{size}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    hashes[key] = [sha256(issued[j]).hexdigest() for j in (1,2)]
            print('recorded',i+1,flush=True)
    check(epoch==len(batches)==72 and first==5+6088*24 and gen==4+5120*24)
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=worker.LIBRARY,
                batches=batches,issued_hash=hashes,arms=ARMS,names=PROJECT,pins=manifest,
                forecasts=PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times179u.json').exists())
    save('times179u',capture(Path(sys.argv[1])),sys.argv[2:])
