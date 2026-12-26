"""Matched passive trials using the same read-only executor in every arm."""
from hashlib import sha256
from os import environ
from pathlib import Path
from random import Random
import sys
import capture184 as worker
from capture184 import c,a,HERE,check,digest,save
from capture184c import pins as base_pins, NAMES as OUTPUTS
from score184c import SEAL
from phase_request_catalog import Confirmed
from phase_request_conflict import ConflictGuard
from phase_request_quiet import QuietHistory


class Prepared(Confirmed):
    """Project contradictions when the source closes. No identity in the rule."""
    def __init__(self,*args):
        super().__init__(*args)
        self.history = QuietHistory()
        self.pending_votes = None

    def _stop(self):
        self.history.stop()
        self.pending_votes = None
        return super()._stop()

    def submit(self,tick,wire,observed,gen,first,n):
        payload = super().submit(tick,wire,observed,gen,first,n)
        if not self.valid:
            return bytes([63])*len(payload)
        self.pending_votes = observed,payload
        if 1 not in payload:
            return payload
        past = self.history.last
        return bytes(63 if m==1 and not past.get(x.query.before,(True,True))[1] else m
                     for x,m in zip(observed,payload,strict=True))

    def commit(self,links,receipts):
        if not super().commit(links,receipts) or self.pending_votes is None:
            return self._stop()
        items,values = self.pending_votes
        self.pending_votes = None
        names = tuple((x.query.request,x.query.before) for x in items)
        try:
            self.history.begin(names,bytes(1 if v&1 else 2 for v in values))
        except ValueError:
            return self._stop()
        return self.history.close(links,verified=True) or self._stop()


SEED = 184403
NAMES = ('control','raw','conflict','prepared','repeat')
PATHS = (4,3,3,3,6)
LIVE = (1,2,3)


def pins():
    paths = (Path(__file__),HERE/'PLAN184T.md',HERE/'score184c.py')
    return base_pins() | {v.name:digest(v) for v in paths}


def forecasts():
    check(digest(HERE/'sealed184c.json')==SEAL)
    doc = c.read('sealed184c')
    check(doc['pins']==base_pins() and tuple(doc['names'])==OUTPUTS)
    return doc['entries']


def expected(records,mode,i):
    raw,test,other = c.recover(records[f'r08b/{mode}/{i}'],3)
    check(test==other)
    return [sha256(bytes(z)).hexdigest() for z in (raw,test,test)]


def capture(root):
    import _phase_frontier as native
    manifest,seals = pins(),forecasts()
    a.c.p.p.provenance(root)
    binary = Path(environ['LAB02_LOCAL_LAUNCH']).resolve(strict=True)
    check(all(sha256((binary.parent/k).read_bytes()).hexdigest()==v for k,v in a.SOURCES.items()))
    check(sha256(Path(native.__file__).read_bytes()).hexdigest()==worker.prev.NATIVE)
    rng,first,gen,epoch = Random(SEED),5,4,0
    batches = {}
    with worker.pair(binary) as (pipe,writer):
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            groups = c.r.batches(raw)
            for mode in c.MODES:
                lost = {j for j,v in enumerate(c.r.losses(len(raw),mode,i)) if v}
                ref = expected(seals,mode,i)
                for n in a.SIZES:
                    epoch += 1
                    pipe.send_bytes(b'reset')
                    streams = {k:cls(*c.setup()) for k,cls in
                               zip(LIVE,(Confirmed,ConflictGuard,Prepared),strict=True)}
                    check(pipe.recv_bytes()==worker.FINISHED.pack(epoch))
                    records,issued = [],{idx:bytearray() for idx in LIVE}
                    for tick,items in groups:
                        wire = tuple(c.Missing(x.query.request,x.query.before) if j in lost else x
                                     for j,x,_ in items)
                        observed = tuple(x for _,x,_ in items)
                        links = tuple(link for _,_,link in items)
                        order,arms = list(range(len(NAMES))),[None]*len(NAMES)
                        rng.shuffle(order)
                        for idx in order:
                            gen += 1
                            arms[idx] = worker.run(pipe,writer,streams.get(idx),epoch,PATHS[idx],
                                                  gen,first,n,tick,wire,observed,links)
                            if idx in LIVE:
                                issued[idx].extend(arms[idx][2])
                            first += len(items)
                        records.append((order,arms))
                    check([sha256(bytes(issued[k])).hexdigest() for k in LIVE]==ref)
                    check(all(streams[k].restored==len(lost) for k in LIVE))
                    batches[f'{mode}/{n}/{i}'] = a.c.p.p.coded(records)
            print('recorded',i+1,flush=True)
    check(len(batches)==epoch==72 and first==5+6088*30 and gen==4+5120*30)
    check(sha256(binary.read_bytes()).hexdigest()==worker.LIBRARY and manifest==pins())
    return dict(seed=SEED,python=sys.version_info[:3],sqlite=a.SOURCES,dll=worker.LIBRARY,
                native=worker.prev.NATIVE,batches=batches,names=NAMES,pins=manifest,forecasts=SEAL)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times184t.json').exists())
    save('times184t',capture(Path(sys.argv[1])),sys.argv[2:])
