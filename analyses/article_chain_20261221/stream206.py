"""On this host, dispatch every prediction immediately to a separate consumer.

Real nanoseconds are independent of logical archive clocks. No control actions.
"""
from hashlib import sha256
from multiprocessing import get_context
from pathlib import Path
from struct import Struct
from time import perf_counter_ns as now
import sys
import predict206 as p
from predict206 import HERE, check, digest, save, v
from measure135 import coded, unpack

HEADER = Struct('>IIII')  # stream, group, first request offset, group size
FROZEN = '50c0d182e83e1be2cb01c364423308fa5c48db24c329e3d4ce79cfe1022fe360'


def encode(job,g,index,masks):
    return HEADER.pack(job,g,index,len(masks))+bytes(masks)


def accept(data, job, group, offset):
    check(len(data)>HEADER.size)
    j,g,i,n = HEADER.unpack_from(data)
    masks = data[HEADER.size:]
    check((j,g,i)==(job,group,offset) and n==len(masks) and 1<=n<=4096
          and 1<=min(masks)<=max(masks)<=63)
    return masks


def consumer(pipe):
    with pipe:
        pipe.send_bytes(b'ready')
        job = 0
        while True:
            first = pipe.recv_bytes(HEADER.size)
            if not first:
                break
            j,groups,n,zero = HEADER.unpack(first)
            check(j==job and 1<=groups<=n<=65536 and not zero)
            idx = 0
            read = []
            for g in range(groups):
                packet = pipe.recv_bytes(HEADER.size+4096)
                entry = now()
                masks = accept(packet,job,g,idx)
                idx += len(masks)
                read.append((entry,now(),packet))
            check(idx==n)
            pipe.send(read)
            job += 1


def pins():
    return dict(model=p.pins(),script=digest(Path(__file__)),frozen=FROZEN)


def timed(models,data,lost,case,job,pipe):
    raw,groups,stamps,receipts = data
    feed = p.Feed(models,lost,case)
    sent = []
    pipe.send_bytes(HEADER.pack(job,len(groups),len(raw),0))
    origin = now()
    for g,(at,batch) in enumerate(groups):
        start = now()
        tick = at+10
        answers = feed.estimate(tick,stamps[batch[0][0]],batch)
        issued = now()
        packet = encode(job,g,batch[0][0],bytes(item[2] for item in answers))
        pipe.send_bytes(packet)
        submitted = now()
        feed.finish(tick,batch,raw,receipts)
        sent.append((start,issued,submitted,now(),packet))
    check(pipe.poll(30))
    logs = pipe.recv()
    finished = now()
    trace = []
    sequence = bytearray()
    sha = sha256()
    for (start,issued,submitted,closed,packet),(entry,accepted,data) in zip(sent,logs,strict=True):
        check(packet==data and origin<=start<=issued<=entry<=accepted<=finished)
        sha.update(data)
        sequence.extend(data[HEADER.size:])
        trace.append([t-origin for t in (start,issued,submitted,closed,entry,accepted)])
    return dict(origin=origin,finished=finished,trace=coded(trace),packets=sha.hexdigest(),
                received=v.m.p.coded(sequence))


def run(root):
    check(digest(HERE/'sealed206.json')==FROZEN)
    stamp = pins()
    models = p.build()
    ctx = get_context('spawn')
    here,remote = ctx.Pipe()
    worker = ctx.Process(target=consumer,args=(remote,))
    worker.start()
    remote.close()
    records = {}
    try:
        check(here.poll(30) and here.recv_bytes()==b'ready')
        for i,rec in enumerate(v.p.archives.m.source(root)):
            data = p.source(rec)
            for mode in v.MODES:
                lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
                for case in p.CASES:
                    name = f'{mode}/{i}/{case}'
                    row = timed(models,data,lost,case,len(records),here)
                    records[name] = row
            print(i+1,flush=True)
        here.send_bytes(b'')
    finally:
        here.close()
        worker.join(10)
        if worker.is_alive():
            worker.terminate()
            worker.join()
    doc = p.c.read('sealed206')
    check(doc['pins']==stamp['model'])
    for name,row in records.items():
        check(row['received']==doc['jobs'].pop(name)['columns'][2])
    check(worker.exitcode==0 and not doc['jobs'] and len(records)==168 and stamp==pins())
    return dict(pins=stamp,records=records)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'stream206.json').exists())
    save('stream206',run(Path(sys.argv[1])),sys.argv[2:])
