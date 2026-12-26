"""Passive simultaneous receipt including the computation of the sensor bit."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys

import capture176t as old
import capture176b as source
from capture176t import ARMS, worker, a, HERE, c, check, digest, save, flatten, FINISHED

SEED = 176302
PIN = '264138917ecadc9d4341c6d2fff92df4fd2360332dada2df808ce7343921824f'
PROJECT = ('base', 'both', 'repeat')


def pins():
    return old.pins() | source.pins() | {p.name:digest(p) for p in (Path(__file__),HERE/'PLAN176U.md')}


def forecasts():
    check(digest(HERE/'sealed176b.json')==PIN)
    bits, full = c.read('sealed176b'), old.forecasts()
    check(bits['pins']==source.pins() and tuple(bits['names'])==source.NAMES
          and bits['parent']==old.PIN and len(bits['entries'])==24)
    return bits['entries'], full['entries']


def expected(entries, i, mode):
    bits, full = entries
    unbound, cases = full[f'r08b/{i}']
    missed, *trace = cases[mode]
    check(not unbound)
    original = old.expected(trace)
    if mode=='clean':
        check(not missed and all(a==b==d for a,b,d in original))
        return missed, original
    n, *encoded = bits[f'{i}/{mode}']
    check(missed==n)
    base, both, _, repeat, *_ = c.recover(encoded,len(source.NAMES))
    result = tuple(zip(base,both,repeat,strict=True))
    check(all((b,p)==(z[0],z[2]) for (b,p,_),z in zip(result,original,strict=True)))
    return n, result


class Sensor:
    """worker.run invokes begin after sending the same marked packet as controls."""
    def __init__(self):
        self.obs = source.Observer(*c.setup())
        self.batch = ()

    @property
    def valid(self):
        return self.obs.valid

    def begin(self, tick, wire, *, complete):
        calls = tuple(source.sensor(self.obs.windows, x) if type(field) is c.Missing else field
                      for field, x in zip(wire,self.batch,strict=True))
        self.batch = ()
        out = self.obs.begin(tick, calls, complete=complete)
        return tuple((v.base,v.projected,v.enriched) for v in out)

    def finish(self, links):
        return self.obs.finish(links)


def capture(root):
    manifest, entries = pins(), forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_SAMPLE']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    batches, hashes = {}, {}
    rng, first, gen, epoch = Random(SEED),5,4,0
    with worker.pair(binary) as (pipe, writer):
        for i, record in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(record)
            groups = c.r.batches(raw)
            for mode in c.MODES:
                lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                n, ref = expected(entries,i,mode)
                check(n==len(lost) and len(raw)==len(ref))
                for size in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    sender = Sensor()
                    check(pipe.recv_bytes()==FINISHED.pack(epoch))
                    records, issued = [], bytearray()
                    for tick, items in groups:
                        wire = tuple(c.Missing(x.query.request, x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        sender.batch = tuple(x for _,x,_ in items)
                        order, arms, back = list(ARMS), {}, None
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            active = sender if idx==worker.TRIPLE else None
                            arms[idx], sent, payload = worker.run(pipe,writer,active,epoch,idx,
                                gen,first,size,tick,wire,links)
                            if active:
                                back = sent
                                issued.extend(payload)
                            first += len(items)
                        records.append((order,[arms[j] for j in ARMS],back))
                    check(issued==flatten(ref))
                    key = f'{mode}/{size}/{i}'
                    batches[key] = a.c.p.p.coded(records)
                    hashes[key] = sha256(issued).hexdigest()
            print('recorded', i+1, flush=True)
    check(epoch==len(batches)==72 and first==5+6088*18 and gen==4+5120*18)
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=worker.LIBRARY,
                batches=batches,issued_hash=hashes,arms=ARMS,names=PROJECT,pins=manifest,
                forecasts=PIN,clean=old.PIN)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times176u.json').exists())
    save('times176u',capture(Path(sys.argv[1])),sys.argv[2:])
