"""Evaluate the same requests through three timed diagnostic paths and a control."""
from multiprocessing import get_context
from pathlib import Path
import json
import sys
import live205 as old
from live205 import (live, p, Order, Work, CONSUMER, Query, Link, Intake, FirstRead,
                     clock, check, c, save, digest, get, LIMIT, HERE)
from phase_request_pair_path import ReadPair, at_use
from phase_request_history import ALL

NAMES = ('control','serial','separate','local')


def pins():
    paths = (HERE/'PLAN205B.md',Path(__file__),p.LAB/'phase_request_pair_path.py')
    return dict(parent=old.pins(),**{x.name:digest(x) for x in paths})


def engine():
    return live.p.m.engine(),p.restore(c.read('model204'))


def compile_pair(models):
    result = set()
    for a,b in [(0,1),(1,0),(7,432)]:
        scope = 'compile','start',1
        for other in (0,1):
            instance = live.Local(scope,*models)
            first = Work(*scope,'x',a,0)
            second = Work(*scope,'y',b,other)
            x = instance.estimate(first,clock(),False)[2][2]
            instance.close(first,clock())
            y = instance.estimate(second,clock(),False)[2][2]
            result.add((x,y))
    check(len(result)==1)
    return result.pop()


def fast_worker(pipe,masks):
    with pipe:
        pipe.send(True)
        while True:
            record = pipe.recv()
            if record is None:
                break
            order = record._replace(received=clock())
            observer = ReadPair(masks,CONSUMER)
            pipe.send(order)
            for i in range(2):
                w,at = pipe.recv()
                entered = clock()
                check(w[:3]==order.scope)
                values = observer.begin(w,at,order,complete=True)
                issued = clock()
                pipe.send((w,at,entered,issued,values))
                done,when,kind = pipe.recv()
                check(done==w and at<=when<=clock())
                if not i:
                    check(observer.close_first(w,when,200,kind,verified=True))


def invoke(mode,services,calls,n,masks,mon):
    pair = []
    opened = {}
    packets = {}
    local = mode=='local'
    start = clock()
    order = None
    if mode!='control':
        first,last = calls
        order = Order(first[:3],first.session,first.request,last.request,
                      (first.service,last.service),CONSUMER,0,start+LIMIT)
        if mon:
            mon.send(order)
            actual = get(mon)
            check(order._replace(received=actual.received)==actual)
            order = actual
        else:
            order = order._replace(received=clock())
            observer = ReadPair(masks,CONSUMER)

    def collect():
        w,ts,entered,issued,values = get(mon)
        check(w==calls[len(packets)] and ts==opened[w])
        packets[w] = entered,issued,values,clock()

    for i,w in enumerate(calls):
        at = clock()
        opened[w] = at
        if mon:
            mon.send((w,at))
        dispatched = clock()
        services[w.service].send((w,n))
        if local:
            entered = clock()
            values = observer.begin(w,at,order,complete=True)
            packets[w] = entered,clock(),values,clock()
        echo,begin,end,raw = get(services[w.service])
        arrived = clock()
        check(echo==w)
        if mon:
            while len(packets)<len(opened) and mon.poll(0):
                collect()
        sampled = clock()
        accepted = ALL
        if i and w in packets:
            _,_,values,received = packets[w]
            accepted = at_use(calls[0],w,at,received,sampled,values,order,CONSUMER,current=True)
        accounted = clock()
        used = clock()
        obj = json.loads(raw)
        check(obj['service']==w.service and set(obj)=={'service','versions'})
        versions = obj['versions']
        check(len(versions)==n)
        if i==0:
            baseline = versions
        check(baseline==versions)
        total = sum(versions.values())
        done = clock()
        if mon:
            mon.send((w,done,True))
        if local and not i:
            check(observer.close_first(w,done,200,True,verified=True))
        pair.append([[at,dispatched,begin,end,arrived,sampled,accounted,used,done],
                     len(versions),total,accepted,w in packets,None])
    if mon:
        while len(packets)<2:
            collect()
    for row,w in zip(pair,calls,strict=True):
        row[-1] = packets.get(w)
    return start,order,pair


def trial():
    stamp = pins()
    masks = compile_pair(engine())
    ctx = get_context('spawn')
    workers = []
    records = []
    try:
        for target,args in [(old.catalogue,(0,)),(old.catalogue,(1,)),
                            (old.observer,()),(fast_worker,(masks,))]:
            a,b = ctx.Pipe()
            child = ctx.Process(target=target,args=(b,*args))
            child.start()
            b.close()
            workers.append((a,child))
            check(get(a) is True)
        arms = [x[0] for x in workers]
        channels = (None,arms[2],arms[3],None)
        for i,(n,reverse,rep) in enumerate(old.design()):
            scope = f's{i}',f't{i}',1
            calls = tuple(Work(*scope,str(i*2+j),s,j)
                          for j,s in enumerate((1,0) if reverse else (0,1)))
            runs = [None]*4
            for j in range(4):
                k = (rep+j)%4
                runs[k] = invoke(NAMES[k],arms,calls,n,masks,channels[k])
            records.append((calls,runs))
        check(stamp==pins())
    finally:
        for a,worker in workers:
            if worker.is_alive():
                try:
                    a.send(None)
                except OSError:
                    pass
            a.close()
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join()
        check(all(child.exitcode==0 for _,child in workers))
    return dict(pins=stamp,masks=masks,names=NAMES,records=records)


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live205b.json').exists())
    save('live205b',trial(),sys.argv[1:])
