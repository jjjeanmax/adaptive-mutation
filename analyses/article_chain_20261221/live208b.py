"""Passive use at the first access to a local result. No network or response actions."""
from collections import defaultdict
from itertools import permutations
from pathlib import Path
import sys
import stream206 as t
from stream206 import p, v, now, digest, check, HERE
from phase_request_history import LIMIT

ORDERS = tuple(permutations(('control','parallel','early')))
CONDITIONS = ((1,'pair'),(256,'pair'),(256,'shared'),(256,'no_bit'))
ALL = 63


def pins():
    return dict(observer=t.pins(),run=digest(Path(__file__)),plan=digest(HERE/'PLAN208B.md'))


def result(offset, n, size):
    return [tuple(range(j+1,j+1+size)) for j in range(offset,offset+n)]


def choose(masks,n,age):
    check(0<=age and n>0)
    if masks is None or age>=LIMIT:
        return bytes([ALL])*n
    check(len(masks)==n and 0<min(masks)<=max(masks)<=ALL)
    return masks


def apply(ledger,masks,work):
    # Resolve all destination objects before inspecting any of the numbers.
    buckets = [ledger[k] for k in masks]
    selected = now()
    used = now()
    for b,x in zip(buckets,work,strict=True):
        b[0] += 1
        b[1] += sum(x)
    return selected,used,now()


def consume(pipe,inbox):
    with pipe,inbox:
        pipe.send('ready')
        job = 0
        while True:
            req = pipe.recv()
            if req is None:
                break
            j,ngroups,n,size = req
            check(j==job and 0<ngroups<=n and size in (1,256))
            ledger = {k:[[0,0] for _ in range(64)] for k in ORDERS[0]}
            offset = 0
            for g in range(ngroups):
                count = None
                for arm in ORDERS[(job+g)%6]:
                    i,m,started = pipe.recv()
                    check(i==offset and 1<=m<=n-offset and count in (None,m))
                    count = m
                    work = result(i,m,size)
                    ready = now()
                    measured = arm!='control'
                    available = measured and inbox.poll(0)
                    packet = inbox.recv_bytes(4112) if available else None
                    masks = t.accept(packet,job,g,i) if available else None
                    sampled = now()
                    used_masks = choose(masks,m,sampled-started)
                    selected,used,end = apply(ledger[arm],used_masks,work)
                    check(used-started<LIMIT or all(x==ALL for x in used_masks))
                    if measured and not available:
                        # The result has already been used. Drain only to align the next call.
                        check(inbox.poll(20))
                        packet = inbox.recv_bytes(4112)
                        check(len(t.accept(packet,job,g,i))==m)
                    pipe.send((ready,sampled,selected,used,end,available,used_masks,packet))
                offset += count
            check(offset==n)
            pipe.send({k:{str(i):b for i,b in enumerate(x) if b[0]} for k,x in ledger.items()})
            job += 1


def trial(models,data,lost,case,job,size,pipe,out):
    raw,groups,stamps,receipts = data
    streams = {k:p.Feed(models,lost,case) for k in ('early','parallel')}
    pipe.send((job,len(groups),len(raw),size))
    trace = []
    order = []
    applied = defaultdict(bytearray)
    for g,(at,batch) in enumerate(groups):
        tick = at+10
        idx = batch[0][0]
        expected = None
        row = []
        for arm in ORDERS[(job+g)%6]:
            started = now()
            if arm!='early':
                pipe.send((idx,len(batch),started))
            packet = None
            if arm!='control':
                feed = streams[arm]
                answers = feed.estimate(tick,stamps[idx],batch)
                masks = bytes(item[2] for item in answers)
                packet = t.encode(job,g,idx,masks)
                issued = now()
                out.send_bytes(packet)
                if arm=='early':
                    pipe.send((idx,len(batch),started))
                feed.finish(tick,batch,raw,receipts)
                check(expected is None or expected==masks)
                expected = masks
            else:
                issued = started
            check(pipe.poll(20))
            ready,sampled,selected,used,end,available,actual,echo = pipe.recv()
            check(packet==echo and started<=ready<=sampled<=selected<=used<=end<=now())
            check(not available or issued<=sampled)
            check(actual==choose(expected if available else None,len(batch),sampled-started))
            applied[arm].extend(actual)
            row.extend([issued-started,ready-started,sampled-started,selected-started,
                        used-started,end-started,int(available)])
        trace.append(row)
        order.extend(expected)
    check(pipe.poll(20))
    return dict(ledger=pipe.recv(),trace=t.coded(trace),forecast=v.m.p.coded(order),
                applied={k:v.m.p.coded(x) for k,x in applied.items()})


def run(root):
    check(digest(HERE/'sealed206.json')==t.FROZEN)
    frozen = p.c.read('sealed206')
    stamp = pins()
    check(frozen['pins']==p.pins())
    models = p.build()
    ctx = t.get_context('spawn')
    here,remote = ctx.Pipe()
    inbox,out = ctx.Pipe(duplex=False)
    worker = ctx.Process(target=consume,args=(remote,inbox))
    worker.start()
    remote.close()
    inbox.close()
    records = {}
    try:
        check(here.poll(30) and here.recv()=='ready')
        for i,rec in enumerate(v.p.archives.m.source(root)):
            data = p.source(rec)
            for mode in v.MODES:
                lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
                for size,case in CONDITIONS:
                    name = f'{mode}/{i}/{case}'
                    row = trial(models,data,lost,case,len(records),size,here,out)
                    check(row['forecast']==frozen['jobs'][name]['columns'][2])
                    records[f'{name}/{size}'] = row
            print(i+1,flush=True)
        here.send(None)
    finally:
        here.close()
        out.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join()
    check(worker.exitcode==0 and len(records)==96 and stamp==pins())
    return dict(pins=stamp,records=records)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'live208b.json').exists())
    t.save('live208b',run(Path(sys.argv[1])),sys.argv[2:])
