"""Two local numerical services. Neither the issued estimate nor the
dependency diagnostic can change what work is executed. No network I/O."""
from itertools import product
from multiprocessing import get_context
from pathlib import Path
from random import Random
import json
import sys
import capture209 as frozen
from live209b import (Work, Query, Link, Intake, PreparedStream, check,
                      p, t, HERE, now, digest)
from phase_request_dependence import Contract, Grid, Dependence
from phase_request_history import LIMIT


def pins():
    paths = (Path(__file__), HERE/'PLAN215.md', HERE/'live209b.py',
             p.LAB/'phase_request_dependence.py', p.LAB/'phase_request_once.py')
    return dict(model=frozen.pins(), **{item.name:digest(item) for item in paths})


def design():
    records = list(product((0,1), (1,4096), range(4), (0,1), range(5), (0,1)))
    Random(270215).shuffle(records)
    return records


def choose(kind, a, b, pivot):
    if kind == 0:
        return a
    if kind == 1:
        return b
    if kind == 2:
        return min(a,b)
    if kind == 3:
        return max(a,b)
    if (a,b) == ((pivot+1)%4,(pivot+2)%4):
        return b
    return a


def matrix(kind, pivot):
    return tuple(choose(kind,a,b,pivot) for a,b in product(range(4),repeat=2))


def send(pipe, payload):
    pipe.send_bytes(json.dumps(payload,separators=(',',':')).encode('ascii'))


def receive(pipe):
    if not pipe.poll(15):
        raise TimeoutError('missing local service response')
    return json.loads(pipe.recv_bytes(16384))


def service(pipe, identity):
    # The services do not receive the selector type, contract or later use.
    with pipe:
        send(pipe, 'ready')
        while True:
            message = receive(pipe)
            if message is None:
                return
            raw, count = message
            begin = now()
            w = Work(*raw)
            check(w.service==identity and 0<=w.resource<4)
            if w.request=='a':
                check(count==0)
                value = (w.resource+1)%4
            else:
                check(w.request=='b' and count in (1,4096))
                page = (identity+1)*100000 + 10000*w.resource
                value = sum(range(page,page+count))
            send(pipe,(w,value,begin,now()))


def issue(stream, w):
    at = now()
    stream.begin(at,at,(Intake(Query(w.request,'line',w.resource,'GET'),w.service),),
                 complete=True)
    ans, = stream.issue(now(),{},trusted=True)
    check(stream.valid)
    return ans.phases


def finish(stream, w):
    check(stream.close((Link(w.request,'line'),),now(),{w.request:200},verified=True))
    closed = p.Completed(w[:3],w.request,'line','line',200,now())
    check(stream.receipt(closed,verified=True))


def read(services, w, count):
    pipe = services[w.service]
    send(pipe,(w,count))
    key,value,start,stop = receive(pipe)
    arrived = now()
    check(Work(*key)==w)
    return key,value,start,stop,arrived


def invoke(services, models, first, n, x, order, rule, measure):
    # A and B have the same endpoints and the same page across purpose pairs.
    # No later consumer instruction is in scope in this function.
    start = now()
    obs = PreparedStream(first[:3],*models)
    proof = decision = None
    if measure:
        spec = Contract(first,'b',1-first.service,matrix(order,x),now(),start+LIMIT)
        # Re-evaluate the exact selector on the finite domain. Materialize
        # through a value-only boundary, not Python object identity.
        # Keep the preconfigured pivot fixed while varying both operands.
        payload = json.dumps(matrix(rule,x))
        received = now()
        values = tuple(json.loads(payload))
        table = Grid(first,'b',1-first.service,values,received)
        cut = now()
        analyser = Dependence(spec,table,start,cut,verified=True)
        proof = (spec,table,cut,now())
    base = issue(obs,first)
    left = read(services,first,0)
    finish(obs,first)
    second = Work(*first[:3],'b',1-first.service,choose(rule,x,left[1],x))
    baseline = issue(obs,second)
    if measure:
        sampled = now()
        forecast = analyser.take(first,second,x,left[1],left[-1],sampled,
                                 baseline,current=True)
        decision = (sampled,forecast,now())
    dispatched = now()
    right = read(services,second,n)
    used = now()
    result = right[1] + left[1]
    finish(obs,second)
    return [start,proof,base,left,baseline,decision,dispatched,right,used,result]


def trial():
    stamp = pins()
    models = p.build()
    ctx = get_context('spawn')
    workers = []
    observed, ledger = [], []
    primary = extra = 0
    try:
        for i in range(2):
            a,b = ctx.Pipe()
            child = ctx.Process(target=service,args=(b,i))
            child.start()
            b.close()
            workers.append((a,child))
            check(receive(a)=='ready')
        services = [item[0] for item in workers]
        for j,(direction,n,value,order,rule,secondary) in enumerate(design()):
            first = Work('s'+str(j//2),'job'+str(j),1,'a',direction,(value+3)%4)
            pair = [None,None]
            for arm in (j%2,1-j%2):
                packet = invoke(services,models,first,n,value,order,rule,arm)
                pair[arm] = packet
                primary += packet[-1]
                if secondary:
                    extra += packet[-1]
                ledger.append((j,arm,now(),primary,extra))
            observed.append((value,pair))
    finally:
        for pipe, child in workers:
            if child.is_alive():
                try:
                    send(pipe,None)
                except OSError:
                    pass
            pipe.close()
            child.join(10)
            if child.is_alive():
                child.terminate()
                child.join()
        check(all(child.exitcode==0 for _,child in workers))
    check(stamp==pins() and len(observed)==320)
    return dict(pins=stamp,observed=t.coded(observed),ledger=t.coded(ledger),
                reference=t.coded(design()))


if __name__=='__main__':
    check(sys.argv[1:]==['--write'] and not (HERE/'live215.json').exists())
    t.save('live215',trial(),sys.argv[1:])
