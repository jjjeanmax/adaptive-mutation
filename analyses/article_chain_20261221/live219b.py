"""Timing for separate read-only projections vs prepared hints, one host."""
from collections import defaultdict
from itertools import permutations
from pathlib import Path
import sys
import time

import capture219b as cap
from live219 import (receive, producer, REV, KEY, CLOCKS, t, p, m, v, digest,
                     check, HERE, ALL, LIMIT, SIZE, now, HintStream)

# Preserve the original wire roles for service and reader; both active
# slots use an early binding, the service sees no labels or forecasts.
WIRE = {'entry_control':1,'hint':4,'distinct':3}
ARMS = EARLY = tuple(WIRE)
ACTIVE = ARMS[1:]
ORDERS = tuple(permutations(ARMS))
SEAL = 'd2da936bc0ed099cee9a361faba5016b73eb3d5f64c80036b561b621761a347e'


def pins():
    check(digest(HERE/'sealed219b.json')==SEAL)
    parent = cap.pins()
    check(p.c.read('sealed219b')['pins']==parent)
    return dict(parent=parent,sequence=SEAL,trial=digest(Path(__file__)))


def order(job,g):
    return ORDERS[(job+g)%len(ORDERS)]


def reader(pipe, source, inbox):
    with pipe,source,inbox:
        pipe.send('ready')
        idx = 0
        while True:
            msg = pipe.recv()
            if msg is None:
                return
            job,ns = msg
            check(job==idx and all(0<n<=4096 for n in ns))
            ledger = {k:[[0,0] for _ in range(64)] for k in ARMS}
            offset = 0
            pipe.send(job)
            for g,n in enumerate(ns):
                for arm in order(job,g):
                    spec = job,REV,g,WIRE[arm],offset,n
                    pipe.send(receive(source,inbox,spec,ledger[arm]))
                offset += n
            pipe.send({arm:{str(i):row for i,row in enumerate(buckets) if row[0]}
                       for arm,buckets in ledger.items()})
            idx += 1


def trial(models,data,lost,job,work,control,channel,expected):
    raw,groups,times,receipts = data
    streams = {arm:cap.feed(models,lost,'pair',HintStream if arm=='hint' else cap.DistinctStream)
               for arm in ACTIVE}
    control.send((job,[len(batch) for _,batch in groups]))
    check(control.poll(30) and control.recv()==job)
    applied = defaultdict(bytearray)
    emitted = defaultdict(bytearray)
    trace = []
    for g,(at,batch) in enumerate(groups):
        tick = at+10
        idx = batch[0][0]
        row = []
        for arm in order(job,g):
            spec = job,REV,g,WIRE[arm],idx,len(batch)
            packet = None
            start = now()
            work.send((spec,start))
            dispatch = now()
            if arm in ACTIVE:
                f = streams[arm]
                out = f.estimate(tick,times[idx],batch)
                masks = bytes(z[2] for z in out)
                packet = KEY.pack(*spec)+masks
                issued = now()
                channel.send_bytes(packet)
                sent = now()
                f.finish(tick,batch,raw,receipts)
                finished = now()
                emitted[arm].extend(masks)
            else:
                issued = sent = finished = dispatch
            check(control.poll(25))
            stamps,event,accepted,used,echo = control.recv()
            check(stamps[0]==start and start<=stamps[1]<=stamps[2]<=stamps[3]
                  <=stamps[7]<=stamps[8]<=stamps[9]<=stamps[10]<=now())
            check(stamps[1]<=stamps[4]<=stamps[5]<=stamps[6]<=stamps[8])
            check(echo==packet and (event!=1 or issued<=stamps[5]))
            check(used==(masks if accepted else bytes([ALL])*len(batch)))
            applied[arm].extend(used)
            row.extend(x-start for x in (dispatch,issued,sent,finished,*stamps[1:]))
            row.extend((event,accepted))
        trace.append(row)
    check(control.poll(20))
    sealed = {arm:v.m.p.coded(x) for arm,x in emitted.items()}
    check(sealed==dict.fromkeys(ACTIVE,expected))
    return dict(emitted=sealed, applied={k:v.m.p.coded(x) for k,x in applied.items()},
                prepared=streams['distinct'].stream.prepared_batches, ledger=control.recv(),
                trace=t.coded(trace))


def capture(root):
    stamp = pins()
    _,locked = m.load()
    prior = p.c.read('sealed219b')['records']
    models = p.build()
    ctx = t.get_context('spawn')
    work,server = ctx.Pipe()
    control,client = ctx.Pipe()
    source,response = ctx.Pipe(duplex=False)
    inbox,channel = ctx.Pipe(duplex=False)
    workers = [ctx.Process(target=producer,args=(server,response)),
               ctx.Process(target=reader,args=(client,source,inbox))]
    for worker in workers:
        worker.start()
    for endpoint in (client,server,source,response,inbox):
        endpoint.close()
    records = {}
    try:
        for pipe in (work,control):
            check(pipe.poll(30) and pipe.recv()=='ready')
        for i,rec in enumerate(m.ARCH.m.source(root)):
            data = p.source(rec)
            for j,row in enumerate(data[0]):
                check(data[3][row[1][0]].arrived>=data[2][j])
            for mode in v.MODES:
                lost = tuple(m.ARCH.m.losses(len(data[0]),mode,i))
                key = f'r08b/{mode}/{i}/pair'
                records[key] = trial(models,data,lost,len(records),work,control,
                                     channel,locked[key][0])
                check(records[key]['prepared']==prior[key[5:]]['DistinctStream']['groups'])
            print(i+1,flush=True)
        work.send(None)
        control.send(None)
    finally:
        for endpoint in (work,control,channel):
            endpoint.close()
        for worker in workers:
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join()
    check(all(w.exitcode==0 for w in workers) and len(records)==24 and pins()==stamp)
    return dict(pins=stamp,records=records,python=sys.version.split()[0],
                clock=vars(time.get_clock_info('perf_counter')),fields=(*CLOCKS,'event','accepted'))


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'live219b.json').exists())
    t.save('live219b',capture(Path(sys.argv[1])),sys.argv[2:])
