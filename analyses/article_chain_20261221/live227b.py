"""Paired local delivery experiment. No external traffic or service changes."""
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

ARMS = ('control','poll','thread')


def pins():
    paths = (Path(__file__),HERE/'PLAN227B.md',HERE/'score227.py')
    return dict(base=original.pins(),added={p.name:a.c.digest(p) for p in paths})


def listen(link,command,ready,mail,ack):
    """Only this reader receives the worker reply when a batch is armed."""
    while command.get() is not None:
        ready.put(True)
        reply = link.recv()
        read = now()
        mail.put(reply)
        published = now()
        ack.put((read,published))


def run(link,groups,arm,channels):
    command,ready,mail,ack = channels
    thread = arm=='thread'
    link.send(('queues' if arm!='control' else arm,len(groups)))
    check(original.get(link) is True)
    log,bins = [],Counter()
    for k,(at,queries,prefix,lanes,done) in enumerate(groups):
        inbox = deque(),deque()
        if thread:
            command.put(k)
            check(ready.get(timeout=30) is True)
        start = now()
        for lane,q in zip(lanes,queries,strict=True):
            inbox[lane].append(q.request)
        sizes = tuple(map(len,inbox))
        sampled = now()
        link.send((k,start,at,queries,prefix,sizes,sampled))
        entry = now()
        blocks = [(i,token,zlib.compress(PAYLOAD)) for i,queue in enumerate(inbox)
                  for token in queue]
        prepared = now()
        reply = None
        if thread:
            try:
                reply = mail.get_nowait()
            except Empty:
                pass
        elif link.poll(0):
            reply = link.recv()
        got = reply is not None
        if got:
            check(reply[0]==k)
        choice = now()
        selected = reply[3] if got else (UNKNOWN,)*len(queries)
        applied = dict(zip((q.request for q in queries),selected,strict=True))
        use = now()
        for lane,token,block in blocks:
            bins[lane,applied[token]] += len(block)
        finish = now()
        if thread:
            read,published = ack.get(timeout=30)
            if not got:
                reply = mail.get_nowait()
        else:
            if not got:
                reply = original.get(link)
            read = published = choice if got else now()
        pos,received,issued,masks = reply
        check(pos==k and all(zlib.decompress(block)==PAYLOAD for _,_,b in blocks))
        link.send(done)
        check(original.get(link) is True)
        clocks = [x-start for x in (sampled,entry,received,issued,prepared,choice,
                                     use,finish,read,published)]
        log.append([sizes,got,masks,clocks])
    return [log,sorted([i,*mask,count] for (i,mask),count in bins.items())]


def capture(root):
    _,data = c.s.verified()
    ctx = mp.get_context('spawn')
    link,remote = ctx.Pipe()
    child = ctx.Process(target=original.worker,args=(remote,))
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
                    for arm in arms:
                        records[f'{key}/{repeat}/{arm}'] = run(link,groups,arm,channels)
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
    check(len(records)==144)
    return dict(pins=pins(),raw=len(PAYLOAD),compressed=len(zlib.compress(PAYLOAD)),
                payload=sha256(PAYLOAD).hexdigest(),records=records)


if __name__=='__main__':
    check(len(sys.argv)==3)
    target = Path(sys.argv[2])
    check(not target.exists())
    raw = json.dumps(capture(Path(sys.argv[1])),sort_keys=True,separators=(',',':')).encode()
    with target.open('xb') as stream:
        stream.write(b64encode(zlib.compress(raw,9))+b'\n')
    print(len(raw),target.stat().st_size,a.c.digest(target))
