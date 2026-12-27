"""Paired first use with direct demand, copied demand and no diagnostic action."""
from base64 import b64encode
from itertools import permutations
import multiprocessing as mp
import random
import sys
import zlib

import live243b as b
from live243b import HERE, Path, DUE, SIZES, REPEATS, digest, require, pack, perf_counter_ns

PLAN = 'b76d287c15d0991b5dac14b316734048490c5b8b09ba231e2c269614ad3b6e44'
DEST = HERE/'records243e.zb64'
MODES = ('control','remote','local')
ORDERS = tuple(permutations(MODES))
CASES = (*b.CASES,(1,'both_lost'),(2,'both_lost'))


def pins():
    extra = {p.name:digest(p) for p in (Path(__file__),HERE/'PLAN243E.md',
                                        HERE/'live243b.py',HERE/'score243b.py')}
    require(extra['PLAN243E.md']==PLAN)
    return dict(base=b.pins(),extra=extra)


def design(reps):
    schedule = [(i,n,mask,fault) for i in range(reps) for n in SIZES for mask,fault in CASES]
    random.Random(243005).shuffle(schedule)
    return schedule


def run(pipe,tick,precomputed,i,n,mask,fault,seed,mode):
    numbers,cached,key = precomputed
    rng = random.Random(seed)
    start = tick()
    consumer = b.Consumer(numbers,key,mask,cached)
    registered = tick()
    views = None
    if mode!='control':
        views = b.observe_pending(consumer,key,registered,fault,i,rng)
    frozen = tick()
    if mode=='remote':
        pipe.send(views)
    issued = tick()
    if mode=='remote':
        pipe.send((key,issued))
    ordered = sorted(numbers)
    v = ordered[3*n//4]-ordered[n//4]
    done = tick()
    reply = None
    if mode=='remote':
        reply = pipe.recv() if pipe.poll(0) else None
    if mode=='local':
        opened = tick()
        masks = b.decide(*views,key,issued)
        reply = key,frozen,opened,masks,tick()
    read = tick() if reply is not None else None
    cancelled = None
    withdrawn = None
    if fault in ('cancel','silent','both_lost'):
        consumer.cancelled = True
        cancelled = tick()
        if mode!='control' and (fault=='cancel' or fault=='silent' and mode=='local'):
            withdrawn = tick()
    cell = 0
    check = None
    if mode!='control':
        check = tick()
        if reply is not None:
            expiry = min((view.expires for view in views if view is not None),default=0)
            if b.applicable(reply[3][2],reply[0],key,issued,read,check,DUE,expiry,
                            withdrawn is not None):
                cell = reply[3][2]
    written = tick()
    first = consumer.evaluate
    arguments = (0,key,v)
    use = tick()
    base = first(*arguments)
    finish = tick()
    if mode=='remote' and reply is None:
        reply = pipe.recv()
        read = tick()
    changes = [consumer.evaluate(1,key,v-1),consumer.evaluate(2,key,v+1)]
    after = tick()
    return dict(start=start,registered=registered,views=None if views is None else list(map(b.raw,views)),
                frozen=frozen,issued=issued,done=done,returned=reply,read=read,check=check,
                written=written,cell=cell,cancelled=cancelled,withdrawn=withdrawn,
                use=use,finish=finish,after=after,v=v,baseline=base,changed=changes)


def capture(reps):
    stamp = pins()
    origin = perf_counter_ns()
    def tick():
        return perf_counter_ns()-origin
    datasets = {(i,n):b.inputs(1000+i,n) for i in range(reps) for n in SIZES}
    rng = random.Random(243007)
    context = mp.get_context('spawn')
    pipe, child = context.Pipe()
    proc = context.Process(target=b.observer,args=(child,origin))
    proc.start()
    child.close()
    rows = []
    try:
        require(pipe.recv()=='ready')
        for i,n,mask,fault in design(reps):
            precomputed = datasets[i,n]
            seed = rng.getrandbits(52)
            order = ORDERS[i%6]
            arms = {mode:run(pipe,tick,precomputed,i,n,mask,fault,seed,mode) for mode in order}
            rows.append(dict(block=i,n=n,group=mask,fault=fault,key=precomputed[-1],
                             order=order,arms=arms))
        pipe.send(None)
    finally:
        pipe.close()
        proc.join(5)
        if proc.is_alive():
            proc.terminate()
            proc.join(5)
    require(proc.exitcode==0 and stamp==pins())
    return dict(pins=stamp,rows=rows,python=list(sys.version_info[:3]))


if __name__=='__main__':
    require(sys.argv[1:] in (['--probe'],['--write']))
    if sys.argv[1]=='--probe':
        data = capture(1)
        print('probe',len(data['rows']),'triples, no file')
    else:
        require(not DEST.exists())
        blob = b64encode(zlib.compress(pack(capture(REPEATS)),9))+b'\n'
        with DEST.open('xb') as f:
            f.write(blob)
        print('sha256',digest(DEST))
