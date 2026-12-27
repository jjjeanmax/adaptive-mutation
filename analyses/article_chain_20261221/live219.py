"""Passive numerical workload. File service, estimator and reader on one host."""
from collections import defaultdict
from itertools import permutations
from multiprocessing.connection import wait
from pathlib import Path
from struct import Struct
from tempfile import TemporaryFile
import sys
import time

import live211b as m
from live211b import p, t, v, digest, check, HERE, ALL, LIMIT, SIZE, now, new_feed
from phase_request_prepared_hint import HintStream

ARMS = ('control','entry_control','late','entry','hint')
ACTIVE = ARMS[2:]
EARLY = ('entry_control','entry','hint')
ORDERS = tuple(permutations(ARMS))
KEY = Struct('>6I')
ENTRY = Struct('>6I2Q')
READY = Struct('>6I4Q')
WIDTH = 8
CLOCKS = ('dispatch','issued','sent','closed','began','compute','made',
          'bound','sampled','chosen','ready','read','use','end')
# The reader and service use a fresh stream per job; revision is part of every frame.
REV = 1


def pins():
    paths = (Path(__file__),HERE/'PLAN219.md',HERE/'capture209.py',HERE/'stream206.py',
             p.LAB/'phase_request_prepared_hint.py',p.LAB/'phase_request_prepared_stream.py')
    return dict(parent=m.pins(),**{f.name:digest(f) for f in paths})


def order(job,g):
    return ORDERS[(job+g)%len(ORDERS)]


def binding(data, spec, layout):
    check(type(data) is bytes and len(data)==layout.size)
    fields = layout.unpack(data)
    check(fields[:6]==spec)
    times = fields[6:]
    check(0<times[0] and all(x<=y for x,y in zip(times,times[1:])))
    return times


def forecast(data,spec):
    check(type(data) is bytes and len(data)==KEY.size+spec[-1])
    check(KEY.unpack_from(data)==spec)
    masks = data[KEY.size:]
    check(1<=min(masks)<=max(masks)<=ALL)
    return masks


def populate(f):
    for i in range(1,m.COUNT+SIZE):
        row = f'{i:07d}\n'.encode('ascii')
        check(len(row)==WIDTH)
        f.write(row)
    f.flush()


def fetch(f,offset,n):
    f.seek(offset*WIDTH)
    block = f.read((SIZE+n-1)*WIDTH).splitlines()
    nums = list(map(int,block))
    check(len(nums)==SIZE+n-1)
    return b''.join(m.BODY.pack(*nums[k:k+SIZE]) for k in range(n))


def producer(pipe, response):
    with pipe,response,TemporaryFile('w+b') as f:
        populate(f)
        pipe.send('ready')
        while True:
            msg = pipe.recv()
            if msg is None:
                return
            began = now()
            spec,start = msg
            job,version,g,a,offset,n = spec
            check(version==REV and 0<=offset<offset+n<=m.COUNT and start<=began)
            if ARMS[a] in EARLY:
                response.send_bytes(ENTRY.pack(*spec,start,began))
            compute = now()
            body = fetch(f,offset,n)
            made = now()
            response.send_bytes(READY.pack(*spec,start,began,compute,made))
            response.send_bytes(body)


def race(source,inbox):
    # The result alone always wakes the reader. A tie favors immediate reading.
    events = wait([source,inbox])
    return int(inbox in events) + 2*int(source in events)


def receive(source,inbox,spec,ledger):
    arm = ARMS[spec[3]]
    n = spec[-1]
    packet = None
    if arm in EARLY:
        start,began = binding(source.recv_bytes(ENTRY.size),spec,ENTRY)
        bound = now()
        event = race(source,inbox) if arm in ACTIVE else 0
    else:
        start,began,compute,made = binding(source.recv_bytes(READY.size),spec,READY)
        ready = bound = now()
        event = int(inbox.poll(0)) if arm in ACTIVE else 0
    if event==1:
        packet = inbox.recv_bytes(KEY.size+4096)
        masks = forecast(packet,spec)
    sampled = now()
    accepted = bool(event==1 and sampled-start<LIMIT)
    used = masks if accepted else bytes([ALL])*n
    targets = [ledger[k] for k in used]
    if arm in EARLY:
        chosen = now()
        first,second,compute,made = binding(source.recv_bytes(READY.size),spec,READY)
        check((first,second)==(start,began))
        ready = now()
        read = now()
    else:
        chosen = now()
        read = now()
    body = source.recv_bytes(n*m.BODY.size)
    use = now()
    if accepted and use-start >= LIMIT:
        accepted = False
        used = bytes([ALL])*n
        targets = [ledger[ALL]]*n
    m.verify_data(body,targets)
    end = now()
    if arm in ACTIVE and packet is None:
        # Late reads are for the recorder alone, after committing the observed sum.
        check(inbox.poll(25))
        packet = inbox.recv_bytes(KEY.size+4096)
        forecast(packet,spec)
    check(not accepted or chosen-start<LIMIT)
    return ((start,began,compute,made,bound,sampled,chosen,ready,read,use,end),
            event,int(accepted),used,packet)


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
                    spec = job,REV,g,ARMS.index(arm),offset,n
                    pipe.send(receive(source,inbox,spec,ledger[arm]))
                offset += n
            pipe.send({arm:{str(i):row for i,row in enumerate(buckets) if row[0]}
                       for arm,buckets in ledger.items()})
            idx += 1


def hint_feed(models,lost,case):
    obj = p.Feed(models,lost,case)
    obj.stream = HintStream(v.m.p.SCOPE,*models)
    return obj


def trial(models,data,lost,job,work,control,channel,expected):
    raw,groups,times,receipts = data
    streams = {arm:(hint_feed if arm=='hint' else new_feed)(models,lost,'pair')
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
            spec = job,REV,g,ARMS.index(arm),idx,len(batch)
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
                hints=streams['hint'].stream.prepared_hints, ledger=control.recv(),
                trace=t.coded(trace))


def capture(root):
    stamp = pins()
    _,locked = m.load()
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
    check(sys.argv[2:]==['--write'] and not (HERE/'live219.json').exists())
    t.save('live219',capture(Path(sys.argv[1])),sys.argv[2:])
