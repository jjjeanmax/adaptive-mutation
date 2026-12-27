"""Timed passive selection of one counter per request, two payload sizes."""
from base64 import b64encode
from collections import Counter, deque
from hashlib import sha256
import json
import multiprocessing as mp
from pathlib import Path
from queue import SimpleQueue, Empty
import sys
from threading import Thread
from time import perf_counter_ns as now
import zlib

import live227 as original
from live227 import HERE, a, check, t, f, c, UNKNOWN, PAYLOAD
from phase_request_counter_selection import Counters
from live227 import TaskModel, QueueCounts, Admission, TaskCounts, JOBS

ARMS = ('control','late','early')
SIZES = (4096,65536)


def pins():
    paths = (Path(__file__),HERE/'PLAN227C.md',HERE/'score227.py',
             a.LAB/'phase_request_counter_selection.py')
    return dict(base=original.pins(),added={p.name:a.c.digest(p) for p in paths})


def listen(link,command,ready,mail,ack):
    while True:
        job = command.get()
        if job is None:
            return
        batch,early = job
        ready.put(True)
        pos,received,issued,pairs = link.recv()
        read = now()
        selected = batch.choose(batch.scope,pairs) if early else None
        mail.put((pos,pairs,selected))
        published = now()
        ack.put((received,issued,read,published))


def worker(link):
    while True:
        job = link.recv()
        if job is None:
            return
        arm,n = job
        observer = None
        if arm!='control':
            model = TaskModel(json.loads(f.MODEL.read_bytes()))
            observer = QueueCounts(model,JOBS) if arm=='queues' else TaskCounts(model,JOBS)
        link.send(True)
        for k in range(n):
            pos,start,at,queries,prefix,counts,arrived = link.recv()
            received = now()
            check(pos==k)
            if arm=='queues':
                sample = Admission(JOBS,frozenset(q.request for q in queries),counts,arrived)
                masks = observer.issue_at(at,queries,prefix,sample,sent=start,decision=received)
            elif arm=='base':
                masks = observer.issue(at,queries,prefix)
            else:
                masks = (UNKNOWN,)*len(queries)
            issued = now()
            link.send((pos,received,issued,tuple(zip((q.request for q in queries),masks,strict=True))))
            done = link.recv()
            if observer:
                check(observer.close(done) and not observer.reason)
            link.send(True)


def get(link):
    check(link.poll(30))
    return link.recv()


def run(link,groups,arm,channels,raw):
    command,ready,mail,ack = channels
    early = arm=='early'
    link.send(('queues' if arm!='control' else arm,len(groups)))
    check(original.get(link) is True)
    log,bins = [],Counter()
    for k,(at,queries,prefix,lanes,done) in enumerate(groups):
        inbox = deque(),deque()
        batch = Counters(tuple(q.request for q in queries))
        command.put((batch,early))
        check(ready.get(timeout=30) is True)
        start = now()
        for j,lane in enumerate(lanes):
            inbox[lane].append(j)
        sizes = tuple(map(len,inbox))
        sampled = now()
        link.send((k,start,at,queries,prefix,sizes,sampled))
        entry = now()
        blocks = [(i,j,zlib.compress(raw)) for i,queue in enumerate(inbox) for j in queue]
        prepared = now()
        try:
            reply = mail.get_nowait()
        except Empty:
            reply = None
        got = reply is not None
        read_choice = now()
        selection = None
        if got and reply[0]==k:
            selection = reply[2] if early else batch.choose(batch.scope,reply[1])
        selected_at = now()
        cells = batch.take(selection)
        use = now()
        for _,j,block in blocks:
            cells[j][1] += len(block)
        finish = now()
        received,issued,read,published = ack.get(timeout=30)
        if not got:
            reply = mail.get_nowait()
        pos,pairs,_ = reply
        check(pos==k and tuple(n for n,mask in pairs)==batch.names)
        values = []
        for j,(lane,cell) in enumerate(zip(lanes,cells,strict=True)):
            check(cell[0]==(pairs[j][1] if got else UNKNOWN))
            values.append(cell[0])
            bins[lane,cell[0]] += cell[1]
        check(all(zlib.decompress(b)==raw and cells[j][1]==len(b) for _,j,b in blocks))
        link.send(done)
        check(original.get(link) is True)
        clocks = [x-start for x in (sampled,entry,received,issued,prepared,read_choice,
                                     use,finish,read,published,selected_at)]
        log.append([sizes,got,[v for _,v in pairs],values,clocks])
    return [log,sorted([i,*mask,count] for (i,mask),count in bins.items())]


def capture(root):
    _,data = c.s.verified()
    ctx = mp.get_context('spawn')
    link,remote = ctx.Pipe()
    child = ctx.Process(target=worker,args=(remote,))
    child.start()
    remote.close()
    channels = tuple(SimpleQueue() for _ in range(4))
    reader = Thread(target=listen,args=(link,*channels),daemon=True)
    reader.start()
    records = {}
    try:
        for i,rec in enumerate(f.m.source(root)):
            for mode in t.frozen.MODES:
                key = f'{i}/{mode}'
                groups = list(original.batches(rec,i,mode,data['jobs'][key]))
                for repeat in range(2):
                    arms = ARMS if (repeat+i)%2==0 else ARMS[::-1]
                    for n in (SIZES if repeat==0 else SIZES[::-1]):
                        for arm in arms:
                            records[f'{key}/{repeat}/{n}/{arm}'] = run(link,groups,arm,channels,
                                                                         PAYLOAD[:n])
            print(i,flush=True)
        channels[0].put(None)
        reader.join(30)
        check(not reader.is_alive())
        link.send(None)
        child.join(30)
        check(child.exitcode==0)
    finally:
        if child.is_alive():
            child.terminate()
            child.join()
        link.close()
    check(len(records)==288)
    return dict(pins=pins(),compressed={n:len(zlib.compress(PAYLOAD[:n])) for n in SIZES},
                payload=sha256(PAYLOAD).hexdigest(),records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
