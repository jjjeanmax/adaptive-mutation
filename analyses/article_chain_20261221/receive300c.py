"""Paired, single-pass timing of early vs end-of-work receipt on benign arrays."""
from collections import deque
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns as ns
import json
import random
import sys
import zlib
import base64

import capture300 as a
from capture300 import check, HERE, sensor, mp

DEST = HERE/'records300c.zb64'
COLUMNS = 'id mode size block kind early gap1 gap2 sent first checked newver ready used queued replica posted observed reply arrival accepted final actual sum copies choice'.split()


def pins():
    paths = (Path(__file__),HERE/'PLAN300C.md')
    return dict(a.pins(),**{f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                            for f in paths})


def execute(directory,arrays,kind,mode,key,order,fault,early,tx,rx):
    total = sum(sum(directory[j]) for j in range(3))
    plan = total%2
    pair = directory[3]
    queue = deque([a.select(pair,plan)])
    version = 2
    packet = None
    checked = arrival = None
    accepted = sensor.UNKNOWN
    def accept():
        if rx.poll(0):
            p = rx.recv()
            t = ns()
            name = sensor.at_use(p[2],key,version)
            return p,t,name,ns()
        return None,None,sensor.UNKNOWN,None
    start = ns()
    tx.send((key,version,kind,pair,plan,order,fault if mode=='missing' else -1,
             fault if mode=='stale' else -1,directory))
    sent = ns()
    total += sum(arrays[pair[0]])
    first = ns()
    if early:
        packet,arrival,accepted,checked = accept()
    if mode=='switch':
        version += 1
        kind = a.KINDS[(a.KINDS.index(kind)+1)%4]
    newver = ns()
    total += sum(arrays[pair[1]])
    ready = ns()
    if not early:
        packet,arrival,accepted,checked = accept()
    final = sensor.at_use(packet[2],key,version) if packet else sensor.UNKNOWN
    used = ns()
    submitted,actual,value = a.serve(a.choose(kind,pair,queue,plan),directory)
    if packet is None:
        packet = rx.recv()
        arrival = ns()
    observed,reply,result = packet
    rep,post,records = rx.recv()
    check(result.task==key and result.generation==2)
    times = (sent,first,checked,newver,ready,used,submitted,rep,post,observed,reply,arrival)
    return (*(t-start if t is not None else None for t in times),accepted,final,actual,
            total+value,[(j,s,v,t-start) for j,s,v,t in records],result.path)


def schedule(trial):
    rng = random.Random(30003)
    for i,mode,size,b,kind,order,fault in a.jobs(trial):
        first = rng.randrange(2)
        for j in range(2):
            yield i*2+j,mode,size,b,kind,order,fault,first^j


def collect(trial):
    ctx = mp.get_context('spawn')
    inp,tx = ctx.Pipe(False)
    mid,out = ctx.Pipe(False)
    rx,end = ctx.Pipe(False)
    procs = [ctx.Process(target=a.replica,args=(inp,out)),ctx.Process(target=a.monitor,args=(mid,end))]
    for p in procs:
        p.start()
    for handle in (inp,mid,out,end):
        handle.close()
    rows = []
    try:
        check(rx.poll(20) and rx.recv() is None)
        for i,mode,size,b,kind,order,fault,early in schedule(trial):
            directory = a.contents(b,mode=='equal')
            arrays = {v:bytes([v])*size for v in directory[3]}
            args = directory,arrays,kind,mode,i,order,fault
            before = a.execute(*args)
            rec = execute(*args,early,tx,rx)
            after = a.execute(*args)
            row = (i,mode,size,b,kind,early,before,after,*rec)
            check(len(row)==len(COLUMNS))
            rows.append(row)
        tx.send(None)
        for p in procs:
            p.join(15)
            check(p.exitcode==0)
    finally:
        for p in procs:
            if p.is_alive():
                p.terminate()
                p.join()
        tx.close()
        rx.close()
    return rows


def read():
    raw = zlib.decompress(base64.b64decode(DEST.read_bytes().strip(),validate=True))
    data = json.loads(raw)
    check(data['pins']==pins() and data['columns']==COLUMNS)
    return data['rows']


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--smoke'],['--collect']))
    if sys.argv[1:]==['--smoke']:
        print('Transport only',len(collect(True)))
    elif sys.argv[1:]==['--collect']:
        check(not DEST.exists())
        initial = pins()
        rows = collect(False)
        check(initial==pins() and len(rows)==2560)
        raw = json.dumps(dict(columns=COLUMNS,pins=initial,rows=rows),
                         sort_keys=True,separators=(',',':')).encode()
        with DEST.open('xb') as f:
            f.write(base64.b64encode(zlib.compress(raw,9))+b'\n')
        print('Stored',len(read()))
    else:
        print('Stored',len(read()))
