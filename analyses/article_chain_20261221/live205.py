"""Two local release catalogues, an independent observer and a client.

Only controlled, ordinary operations. No network, actions or incident labels.
The client consumes both manifests regardless of the diagnostic answer.
"""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
from time import perf_counter_ns as clock
import json
import sys
import predict205 as capture
import live204 as live
import live201
from predict205 import HERE, check, c, save, digest, FirstRead
from live204 import p, Work, Intake, Query, Link
from phase_request_first_read import Order
from phase_request_history import LIMIT

SEED = 260205
CONSUMER = 'release-validator'


def pins():
    return dict(capture=capture.pins(),script=digest(Path(__file__)),
                live201=digest(HERE/'live201.py'),live204=live.pins())


def design():
    cases = list(product((1,256),(False,True),range(32)))
    Random(SEED).shuffle(cases)
    return cases


def get(pipe):
    if not pipe.poll(15):
        raise TimeoutError('missing child response')
    return pipe.recv()


def catalogue(pipe,service):
    # The services rebuild their respective public catalogues on each read.
    with pipe:
        pipe.send(True)
        while True:
            req = pipe.recv()
            if req is None:
                break
            work,n = req
            check(work.service==service and n in (1,256))
            at = clock()
            versions = {str(k):k%13+1 for k in range(n)}
            doc = json.dumps(dict(service=service,versions=versions),
                             separators=(',',':')).encode('ascii')
            pipe.send((work,at,clock(),doc))


def observer(pipe):
    models = live.p.m.engine()
    tables = p.restore(c.read('model204'))
    with pipe:
        pipe.send(True)
        while True:
            record = pipe.recv()
            if record is None:
                break
            order = record._replace(received=clock())
            engine = live.Local(order.scope,models,tables)
            stream = FirstRead(order.scope,CONSUMER)
            pipe.send(order)
            for _ in range(2):
                w,at = pipe.recv()
                entered = clock()
                check(w[:3]==order.scope)
                field = Intake(Query(w.request,w.session,w.resource,'GET'),w.service)
                prev, = stream.begin(at,(field,),complete=True)
                # The serial model sees this call only on receipt. The source
                # clock above stays authoritative for the order and deadline.
                b = engine.estimate(w,entered,False)[2][2]
                variants = prev.alternatives(b,at,order,trusted=True)
                issued = clock()
                pipe.send((w,at,entered,issued,variants))
                done,when,kind = pipe.recv()
                check(done==w and at<=when<=clock())
                engine.close(w,clock())
                check(stream.close((Link(w.request,w.session),),{w.request:200},
                                   {w.request:kind},verified=True))


def invoke(pipes,jobs,n,mon):
    pair = []
    baseline = None
    stamps = {}
    packets = {}

    def collect():
        packet = get(mon)
        j = len(packets)
        check(j<2 and packet[:2]==(jobs[j],stamps[jobs[j]]))
        packets[jobs[j]] = packet[2:],clock()

    for w in jobs:
        at = clock()
        if mon:
            stamps[w] = at
            mon.send((w,at))
        dispatched = clock()
        pipes[w.service].send((w,n))
        echo,begin,end,raw = get(pipes[w.service])
        arrived = clock()
        check(echo==w)
        if mon:
            while len(packets)<len(stamps) and mon.poll(0):
                collect()
        recorded = clock()
        used = clock()
        obj = json.loads(raw)
        check(obj['service']==w.service and set(obj)=={'service','versions'})
        versions = obj['versions']
        check(len(versions)==n)
        if baseline is None:
            baseline = versions
        check(baseline==versions)
        total = sum(versions.values())
        done = clock()
        if mon:
            mon.send((w,done,True))
        pair.append([[at,dispatched,begin,end,arrived,recorded,used,done],
                     len(versions),total,None])
    if mon:
        while len(packets)<len(stamps):
            collect()
        for row,w in zip(pair,jobs,strict=True):
            row[3] = packets[w]
    return pair


def trial():
    stamp = pins()
    ctx = get_context('spawn')
    workers = []
    jobs = []
    try:
        for target,args in [(catalogue,(0,)),(catalogue,(1,)),(observer,())]:
            a,b = ctx.Pipe()
            child = ctx.Process(target=target,args=(b,*args))
            child.start()
            b.close()
            workers.append((a,child))
            check(get(a) is True)
        pipes = [x[0] for x in workers]
        mon = pipes[-1]
        for i,(n,reverse,rep) in enumerate(design()):
            endpoints = (1,0) if reverse else (0,1)
            scope = f's{i}',f't{i}',1
            pair = tuple(Work(*scope,str(i*2+j),s,j) for j,s in enumerate(endpoints))
            arms = [None,None]
            first = rep%2
            for enabled in (first,1-first):
                if enabled:
                    record = Order(scope,scope[0],pair[0].request,pair[1].request,
                                   endpoints,CONSUMER,0,clock()+LIMIT)
                    mon.send(record)
                    order = get(mon)
                    check(order._replace(received=0)==record)
                arms[enabled] = invoke(pipes,pair,n,mon if enabled else None)
            jobs.append((pair,order,first,*arms))
        check(stamp==pins())
    finally:
        for a,worker in workers:
            if worker.is_alive():
                try:
                    a.send(None)
                except (BrokenPipeError, OSError):
                    pass
            a.close()
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join()
        check(all(worker.exitcode==0 for _,worker in workers))
    return dict(pins=stamp,records=jobs)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live205.json').exists())
    save('live205',trial(),sys.argv[1:])
