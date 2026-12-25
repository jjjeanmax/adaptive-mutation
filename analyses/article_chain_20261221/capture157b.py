"""Passive two-process timing. Decision and request share one dispatch.

The receiver consumes only on the local statement's start event and
never sends a second request or blocks to obtain a phase. The clocks
below refer to new measurements. Historical ticks only group inputs.
"""
from contextlib import closing,contextmanager
from itertools import count,groupby
from multiprocessing import get_context
from pathlib import Path
from random import Random
from struct import Struct
from time import perf_counter_ns as clock
import sys

import capture157 as first
from capture157 import p,check,digest,HERE,LAB,read,save,SQL,ALL,LIMIT,Query,Completion
from phase_request_routed import Receiver
from phase_request_local_entry import Invocation,Offer,LocalEntry

SEED = 157302
COMMAND = Struct('!11Q')
END = Struct('!10Q')


def pins():
    paths = (HERE/'PLAN157B.md',Path(__file__),LAB/'phase_request_local_entry.py',
             HERE/'score157.json')
    return dict(first.pins(), **{file.name:digest(file) for file in paths})


def worker(pipe):
    import apsw
    with closing(pipe), closing(apsw.Connection(':memory:')) as raw, \
         closing(apsw.Connection(':memory:')) as traced:
        for db in (raw,traced):
            db.execute('CREATE TABLE t(k INTEGER PRIMARY KEY, v INTEGER)')
            db.executemany('INSERT INTO t VALUES(?, ?)',((j,j+1) for j in range(256)))
            for n in (1,256):
                check(len(list(db.execute(SQL,(n,))))==n)
        gate = LocalEntry()

        def entered(event):
            nonlocal start,applied,mask
            start = clock()
            check(event['sql']==SQL and not event.get('trigger'))
            if mode==2:
                mask = gate.take(binding,start,live=True)
                applied = clock()

        traced.trace_v2(apsw.SQLITE_TRACE_STMT,entered)
        pipe.send((apsw.apswversion(),apsw.sqlitelibversion()))
        last = 0
        while message := pipe.recv_bytes():
            arrived = clock()
            seq,gen,call,n,mode,t1,t2,t3,opened,issued,answer = COMMAND.unpack(message)
            binding = Invocation(seq,gen,call)
            offer = Offer(Invocation(t1,t2,t3),opened,issued,answer)
            check(seq==last+1 and n in (1,256) and mode in (0,1,2)
                  and binding==offer.binding and
                  0<=opened<=issued<=arrived and 1<=answer<=ALL)
            last,start,applied,mask = seq,0,0,0
            if mode==2:
                gate.arm(binding,offer,arrived)
            begin = clock()
            cursor = (traced if mode else raw).cursor().execute(SQL,(n,))
            row = next(cursor)
            fetched = clock()
            low = clock()
            total = 0 + row[0]
            high = clock()
            for v, in cursor:
                total += v
            done = clock()
            check(total==n*(n+1)//2 and bool(start)==bool(mode) and bool(applied)==(mode==2))
            pipe.send_bytes(END.pack(seq,arrived,begin,start,applied,fetched,low,high,done,mask))


@contextmanager
def pair():
    ctx = get_context('spawn')
    owner, peer = ctx.Pipe()
    child = ctx.Process(target=worker,args=(peer,))
    child.start()
    peer.close()
    try:
        check(owner.poll(45))
        versions = owner.recv()
        yield owner,versions
        owner.send_bytes(b'')
        child.join(10)
        check(child.exitcode==0)
    finally:
        owner.close()
        if child.is_alive():
            child.terminate()
            child.join()


def run_one(pipe,n,seq,gen,key,k,owner,version,call,expected):
    q,service = call
    current = Query(*q)
    opened = clock()
    mask = owner.take(version,current,service,live=True) if k==2 else ALL
    issued = clock()
    packet = COMMAND.pack(seq,gen,key,n,k,seq,gen,key,opened,issued,mask)
    sent = clock()
    pipe.send_bytes(packet)
    t,arrived,begin,start,applied,fetched,low,high,done,actual = END.unpack(pipe.recv_bytes())
    check(seq==t and opened<=issued<=sent<=arrived<=begin<=fetched<=low<=high<=done<=clock())
    check((k==0 and start==0) or (k>0 and begin<=start<=fetched))
    if k==2:
        check(mask==expected and start<=applied<=fetched)
        check(actual==expected or (actual==ALL and applied-opened>=LIMIT))
    else:
        check(applied==actual==0)
    return [issued-opened,sent-opened,arrived-opened,begin-opened,
            start-opened if start else None,applied-opened if applied else None,
            fetched-opened,low-opened,high-opened,done-opened,actual]


def replay(pipe,n,rows,model,rng,serial,generations,hidden,frozen):
    owner = Receiver(*model,prepared=True)
    services,objects,out,groups = {},{},[],[]
    for tick,items in groupby(rows,lambda x:x[0]):
        calls,block = [],list(items)
        offset = len(out)
        for _,(request,before,key,method),_ in block:
            service = services.setdefault(key[0],len(services))
            obj = objects.setdefault(key,len(objects))
            calls.append((Query(request,before,obj,method),service))
        version = owner.register(tick,tuple(calls))
        gen = next(generations)
        check(version is not None)
        for key,call in enumerate(calls,1):
            order,results = [0,1,2],[None]*3
            rng.shuffle(order)
            x,y,index = frozen[len(out)]
            expected = ALL if index is None else (x,y)[index]
            for k in order:
                results[k] = run_one(pipe,n,next(serial),gen,key,k,owner,version,call,expected)
            out.append((order,*results))
        updates = []
        for j,((q,_),(_,_,(after,status))) in enumerate(zip(calls,block,strict=True)):
            gap = hidden[offset+j]
            updates.append(Completion(q,after,200 if gap else status,not gap))
        changes = tuple(updates)
        at = clock()
        check(owner.finish(version,changes,complete=True))
        groups.append((len(block),clock()-at))
    check(len(out)==len(hidden)==len(frozen))
    return groups,out


def collect(root):
    p.provenance(root)
    check(digest(HERE/'sealed153.json')==first.PIN)
    sealed = read('sealed153')
    frozen = pins()
    check(sealed['pins']==first.prior.pins())
    model = p.models()
    batches = {}
    rng,serial,generations = Random(SEED),count(1),count(1)
    with pair() as (pipe,versions):
        for i,run in enumerate(p.m.source(root)):
            rows = p.m.incoming(run)
            for n,mode in first.CELLS:
                entry = sealed['cases'][f'r08b/{mode}/{i}']
                values = p.unpack(entry['masks'])
                check(first.a.sealed(values)==entry)
                hidden = first.a.gaps(len(rows),mode,i)
                batch = replay(pipe,n,rows,model,rng,serial,generations,hidden,values)
                batches[f'{n}/{mode}/{i}'] = p.coded(batch)
            print('recorded',i+1,flush=True)
    check(len(batches)==60 and next(serial)==91321 and pins()==frozen)
    return dict(seed=SEED,pins=frozen,forecasts=first.PIN,python=sys.version_info[:3],
                versions=versions,batches=batches)


if __name__=='__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'times157b.json').exists())
    save('times157b',collect(Path(sys.argv[1])),sys.argv[2:])
