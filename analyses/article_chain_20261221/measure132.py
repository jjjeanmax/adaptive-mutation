"""Two fixed request schedules, equal use instants, no outcome inputs to the worker."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
import random
import sys
import time

import oldmeasure122 as o
from oldmeasure122 import HERE, STEP, require, pack, sha, encode, decode, m, z
from ownership108 import runs, ARCHIVES
from phase_pair_break import PairBreak, NAMES

MS = 1_000_000
SEC = 1000*MS
OFFSETS = (0,35*MS)
RULES = ('renew','ten','fresh',*NAMES)
SIZES = dict(r04=(72,360),r06=(216,480))
FILES = ('measure132.py','PLAN132.md','live119.py','verify114.py','snap120.py',
         'measure121.py','held121.py','oldmeasure122.py','ownership108.py',
         'dual121_weights.json',*('../../experiments/article2-attack-state-lab-v02/phase_'+x+'.py'
         for x in ('refresh','dual','pair_break','local_pause','boundary','return_snapshot')))


def pins(archive,mode):
    return dict(archive=archive,mode=mode,offsets=list(OFFSETS),rules=list(RULES),
                source=o.earlier.PIN if archive=='r04' else ARCHIVES['r06'][1],
                files={x:sha(HERE/x) for x in FILES})


def ticks(last,offset):
    require(offset in OFFSETS and last in (360,480),'clock')
    return range(4,last+int(bool(offset)))


def inputs(folder,archive,mode):
    n,last = SIZES[archive]
    i = m.MODES.index(mode)
    old = archive=='r04'
    records = o.earlier.read(folder) if old else runs(folder,'r06')
    require(len(records)==n,'population')
    drop,jitter,client = (random.Random(k+i) for k in
                           ((1227100,1227200,1227300) if old else (1192026,1193026,1205026)))
    masks = z.masks()
    for pos,record in enumerate(records):
        batches,_ = m.server(record['events'],mode,drop,jitter)
        lost = ([[client.random()<.1 for _ in range(2)] for _ in range(last-3)]
                if old else [one for one,_ in next(masks)])
        yield pos,batches[:last-3],z.lanes(record),lost


def messages(data,offset):
    pos,batches,slots,lost = data
    last = len(batches)+3
    grid = ticks(last,offset)
    ends = [(t*STEP-offset)/SEC for t in grid]
    stream = [[] for _ in grid]
    for batch in batches:
        for event in batch:
            k = bisect_right(ends,event['received_s'])
            if k == len(grid):
                continue
            row = event.copy()
            if offset:
                for key in ('occurred_s','received_s'):
                    row[key] = row[key] + offset/SEC
            require((0 if k==0 else (grid[k]-1)/20)<=row['received_s']<grid[k]/20,
                    'clock edge')
            stream[k].append(row)
    for k,tick in enumerate(grid):
        j = k-int(bool(offset))
        cut = tick*STEP-offset
        if j<0:
            frame = None
        else:
            frame = m.f.snapshot(slots,cut,lost[j])
            frame['until'] += offset
            for part in frame['parts']:
                if part is not None:
                    part['tail'] = [[t+offset,s] for t,s in part['tail']]
        header = dict(session=f's{pos:011d}',task=f't{pos:011d}',tick=tick,final=tick==grid[-1],
                      events=stream[k],sources=o.old.SOURCES)
        yield [header,frame]


class Worker(o.Worker):
    def __init__(self):
        super().__init__()
        self.monitor = None

    def update(self,request):
        row,frame = request
        tick,final = row['tick'],row['final']
        if tick==4:
            require(self.monitor is None,'unreleased stream')
            self.monitor = PairBreak()
        ids = row['session'],row['task']
        base = self.base.update(row)
        top,prob = base['top'],base['prob']
        status = base['source']
        renew = base['responses']['renew'][0][1]
        ten = self.snapshot.apply(ids,tick,frame,renew,status,final)
        joint,_ = self.model.step(ids,tick,row['events'],frame,final,ten,status)
        observed = status=='observed'
        fresh = self.refresh.step(ids,tick,row['events'],frame,renew,ten,observed,
                                  top,prob,joint['mix'],joint['veto'],final)['fresh']
        variants = self.monitor.step(tick,row['events'],frame,fresh,observed)
        if final:
            require(self.monitor.pause.base.valid,'invalid client history')
            self.monitor = None
        return [*ids,tick,renew,ten,fresh,*variants]


def check(row):
    require(type(row) is list and len(row)==len(RULES)
            and all(type(i) is int and i in range(7) for i in row),'code')
    _,_,fresh,strict,broken,guarded = row
    require(strict in (fresh,0,6) and guarded in (6,broken) and broken in (6,strict)
            and (strict in (1,4) or strict==broken==guarded),'expiry')


def capture(worker,stream):
    digest = sha256()
    codes,costs = [],[]
    for msg in stream:
        start = time.perf_counter_ns()
        wire = pack(msg)
        reply = pack(worker.update(z.parse(wire)))
        response = z.parse(reply)
        header = msg[0]
        require(response[:3]==[header['session'],header['task'],header['tick']],'binding')
        check(response[3:])
        costs.append(time.perf_counter_ns()-start)
        codes.append(response[3:])
        digest.update(wire)
        digest.update(reply)
    worker.closed()
    raw = [digest.hexdigest(),encode(codes),encode(costs)]
    return [*raw,sha256(pack(raw)).hexdigest()]


def unpack(entry,data,offset):
    require(sha256(pack(entry[:3])).hexdigest()==entry[3],'clock seal')
    codes,costs = decode(entry[1]),decode(entry[2])
    digest = sha256()
    for msg,row,cost in zip(messages(data,offset),codes,costs,strict=True):
        check(row)
        require(type(cost) is int and cost>0,'duration')
        h = msg[0]
        digest.update(pack(msg))
        digest.update(pack([h['session'],h['task'],h['tick'],*row]))
    require(digest.hexdigest()==entry[0],'message seal')
    return codes,costs


def measure(folder,archive,mode,write):
    path = HERE/(archive+'_'+mode+'132_trace.json')
    meta = pins(archive,mode)
    require(not(write and path.exists()),'existing trace')
    prior = None if write else z.read(path.stem)
    n,last = SIZES[archive]
    require(write or (prior['meta']==meta and len(prior['runs'])==n),'inputs')
    out = []
    with o.earlier.threadpool_limits(limits=1):
        engines = [Worker(),Worker()]
        for data in inputs(folder,archive,mode):
            pos = data[0]
            rows = [None,None]
            for j in (pos%2,1-pos%2):
                offset = OFFSETS[j]
                rows[j] = capture(engines[j],messages(data,offset))
                if not write:
                    saved = prior['runs'][pos][j]
                    unpack(saved,data,offset)
                    require(saved[:2]==rows[j][:2],'decision drift')
            out.append(rows)
            if len(out)%24==0:
                print(archive,mode,len(out),flush=True)
    require(len(out)==n and meta==pins(archive,mode),'inputs changed')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(meta=meta,runs=out)))
    print(path.name,sha(path),flush=True)


if __name__=='__main__':
    folder,mode,*args = sys.argv[1:]
    require(args in ([],['--write']) and mode in m.MODES,'flags')
    for archive in SIZES:
        measure(Path(folder),archive,mode,bool(args))
