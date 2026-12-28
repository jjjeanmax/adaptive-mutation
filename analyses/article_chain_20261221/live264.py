"""Two real passive counters in parallel with independent numerical work."""
from base64 import b64encode,b64decode
import json
import multiprocessing as mp
from pathlib import Path
import struct
import sys
from time import perf_counter_ns as now
import zlib

import capture262 as t
import live259c as old
from live259c import compute, RESULT, WORK, SIZES, clock_info
from capture262 import check, HERE, a, ContinuationHistory
from phase_request_decision_counter import DecisionCounter, LIMIT

DEST = HERE/'records264.zb64'
MODES = ('clean','both_bursts/0')
LOCK = '6d4d7a1cd036f514d2fe054826be4acfb1281aa149c87606f6566572ed44162a'
MESSAGE = struct.Struct('<QQQQB')
LOG = struct.Struct('<11Q3B')


def pins():
    paths = (Path(__file__),HERE/'PLAN264.md',Path(t.__file__),t.DEST,
             Path(old.__file__),Path(old.prev.__file__),a.LAB/'phase_request_decision_counter.py')
    check(a.c.digest(t.DEST)==LOCK and old.LIMIT==LIMIT)
    return t.pins() | {f.name:a.c.digest(f) for f in paths}


def consume(pipe):
    # No access to the result pipe, history or labels.
    with pipe:
        serial = 0
        pipe.send(clock_info())
        while True:
            config = pipe.recv()
            if config is None:
                return
            previous,n = config
            check(previous>=serial and n>0)
            counter = DecisionCounter(previous)
            pipe.send(True)
            for _ in range(n):
                packet = pipe.recv_bytes()
                received = now()
                serial,pos,start,issued,mask = MESSAGE.unpack(packet)
                check(issued<=received)
                chosen,applied,end = counter.record(serial,pos,start,mask,issued)
                pipe.send((serial,pos,mask,chosen,received,applied,end))
            pipe.send(counter.totals)


def configure(work,size,n):
    work.send((size,n))
    check(work.recv() is True)
    k = size//4
    return k*(k+1)*(2*k+1)//6


def finish(result,serial,pos,start,expected):
    check(result.poll(10))
    number,token,release,arrived,ready,value = RESULT.unpack(result.recv_bytes())
    check((serial,pos,start,expected)==(number,token,release,value))
    check(start<=arrived<=ready<=now())
    return arrived-start,ready-start


def control(work,result,size,n,serial):
    expected = configure(work,size,n)
    rows = []
    for pos in range(1,n+1):
        serial += 1
        start = now()
        work.send_bytes(WORK.pack(serial,pos,start))
        rows.append(finish(result,serial,pos,start,expected)[1])
    return rows,serial


def observations(rec,i,case):
    stream = t.old.inputs(rec,i,case.partition('/')[0])
    sizes = iter((e['request_id'],e['bytes']) for e in rec['events'] if t.p.direct(e))
    clients = t.notes(rec['clients'],0,'both')
    note = next(clients,None)
    for at,q,receipts,notice,change in stream:
        batch = []
        while note is not None and note.received<at:
            batch.append(note)
            note = next(clients,None)
        yield at,q,receipts,notice,change,tuple(batch)
        result,witness = next(stream)
        token,size = next(sizes)
        check(token==q.token)
        yield result,witness,size
    check(next(sizes,None) is None)


def measure(work,result,pipe,size,n,serial,stream,tree,rules):
    expected = configure(work,size,n)
    pipe.send((serial,n))
    check(pipe.recv() is True)
    observer = ContinuationHistory(tree,rules)
    local = DecisionCounter(serial)
    remote = [0]*64
    tickets = {}
    rows = []
    for pos,(at,q,receipts,notice,change,batch) in enumerate(stream,1):
        serial += 1
        start = now()
        work.send_bytes(WORK.pack(serial,pos,start))
        mask = observer.continuation(at,q,receipts,notice=notice,change=change,
                    proof=tickets.get(q.before),notes=batch).joint
        issued = now()
        here,applied,end = local.record(serial,pos,start,mask,issued)
        pipe.send_bytes(MESSAGE.pack(serial,pos,start,issued,mask))
        check(pipe.poll(10))
        number,token,echo,there,received,applied2,end2 = pipe.recv()
        back = now()
        check((number,token,echo)==(serial,pos,mask))
        remote[there] += 1
        arrived,ready = finish(result,serial,pos,start,expected)
        rows.append((arrived,ready,issued-start,applied-start,end-start,
                     received-start,applied2-start,end2-start,back-start,mask,here,there))
        outcome,witness,length = next(stream)
        proof = observer.close(outcome,witness,size=length,access_source=witness is not None)
        check(not observer.broken)
        if q.before!=outcome.after:
            tickets.pop(q.before,None)
            tickets[outcome.after] = proof
    check(len(rows)==n and sum(local.totals)==n and tuple(remote)==pipe.recv())
    check(local.totals==tuple(sum(row[-2]==m for row in rows) for m in range(64)))
    return rows,serial


def unpack(entry):
    n,digest,encoded = entry
    data = b64decode(encoded,validate=True)
    check(n>0 and len(data)==n*LOG.size and digest==a.pin(data))
    for row in LOG.iter_unpack(data):
        left,right,arrived,ready,issued,use,end,received,use2,end2,back,mask,here,there = row
        check(left>0 and right>0 and arrived<=ready)
        check(issued<=use<=end<=received<=use2<=end2<=back and 1<=mask<=63)
        check(here==(mask if use<LIMIT else 63) and there==(mask if use2<LIMIT else 63))
        yield row


def capture(root):
    stamp = pins()
    tree = t.CompletionModel(json.loads(t.p.f.MODEL.read_bytes()))
    rules = t.format262.table()
    ctx = mp.get_context('spawn')
    work,worker = ctx.Pipe()
    result,answer = ctx.Pipe(duplex=False)
    pipe,other = ctx.Pipe()
    children = [ctx.Process(target=compute,args=(worker,answer)),
                ctx.Process(target=consume,args=(other,))]
    for child in children:
        child.start()
    for channel in (worker,answer,other):
        channel.close()
    runs = {}
    serial = 0
    try:
        info = clock_info()
        check(work.recv()==info and pipe.recv()==info)
        for i,rec in enumerate(a.ARCH.m.source(root)):
            n = sum(t.p.direct(e) for e in rec['events'])
            for mode in MODES:
                for size in (SIZES if i%2==0 else SIZES[::-1]):
                    before,serial = control(work,result,size,n,serial)
                    rows,serial = measure(work,result,pipe,size,n,serial,
                                          observations(rec,i,mode),tree,rules)
                    after,serial = control(work,result,size,n,serial)
                    data = b''.join(LOG.pack(l,r,*row) for l,row,r in
                                    zip(before,rows,after,strict=True))
                    runs[f'{i}/{mode}/{size}'] = (n,a.pin(data),b64encode(data).decode('ascii'))
            print(i,serial,flush=True)
        work.send(None)
        pipe.send(None)
    finally:
        for channel in (work,pipe,result):
            channel.close()
        for child in children:
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join(5)
    check(all(c.exitcode==0 for c in children) and len(runs)==48 and serial==73056)
    check(pins()==stamp)
    archive = json.loads(t.DEST.read_bytes())['records']
    for key,entry in runs.items():
        expected = t.unpack(archive[key.rsplit('/',1)[0]])
        check([r[-3] for r in unpack(entry)]==[r[t.ARMS.index('joint')] for r in expected])
    return dict(pins=stamp,runs=runs,clock=info,python=list(sys.version_info[:3]),
                original_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive = capture(Path(sys.argv[1]))
    data = json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
