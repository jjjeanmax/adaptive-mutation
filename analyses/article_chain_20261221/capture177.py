"""Randomized, paired time to receipt with identical precommitted predictions."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys
import capture176u as original
from capture176u import (worker, a, HERE, c, check, digest, save, flatten, FINISHED,
                         PROJECT, PIN, old, source, expected, forecasts, Sensor)
from phase_request_indexed import Observer

SEED = 177301
ARMS = (0,1,2,4)


def pins():
    paths = (Path(__file__),HERE/'PLAN177.md',c.model.LAB/'phase_request_indexed.py')
    return original.pins() | {v.name:digest(v) for v in paths}


class Indexed(Sensor):
    def __init__(self):
        self.obs = Observer(*c.setup())
        self.batch = ()

    def begin(self, tick, wire, *, complete):
        calls = tuple(source.sensor(self.obs.windows, x) if type(field) is c.Missing else field
                      for field,x in zip(wire,self.batch,strict=True))
        self.batch = ()
        return self.obs.begin(tick,calls,complete=complete)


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
                    senders = {1:Sensor(),2:Indexed()}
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
                forecasts=PIN,clean=old.PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times177.json').exists())
    save('times177',capture(Path(sys.argv[1])),sys.argv[2:])
