"""Timed, passive compression workload. No network, actions or incident labels."""
from collections import Counter
from itertools import permutations
import json
import multiprocessing as mp
from pathlib import Path
from random import Random
import sys
from time import perf_counter_ns as now
import zlib

import capture223 as frozen
from capture223 import HERE, SEAL, TaskModel, UNKNOWN, a, check, f, prior, verify_or_write
from phase_request_handler_history import signature
from phase_request_task_intake import Receipt, Task
from phase_request_two_lines import describe, GAP

LOCK = '67d788fac208bf64ed03665ab2e4922a86e03e6408290e2da9bab5f07cbfc38b'
DATA = HERE/'live223.json'
WAYS = ('control','direct','prepared')
SIZES = (4096,65536)
ORDERS = tuple(permutations(WAYS))
STAMPS = ('work','ready','arrival','poll','receipt','choice','use','end')


def pins():
    paths = (Path(__file__),HERE/'TIMING223.md',HERE/'score199.py',
             HERE/'score138.py',HERE/'pairs183.py')
    return dict(forecasts=LOCK,added={x.name:a.c.digest(x) for x in paths})


def sealed():
    d = json.loads(SEAL.read_bytes())
    check(verify_or_write(SEAL,d,False)==LOCK and d['pins']==frozen.pins())
    check(d['arms']==list(frozen.ARMS) and d['cuts']==list(frozen.CUTS))
    return d


def pairs(root,model):
    """Select the specified pairs offline. No grading fields pass into the timer."""
    old = frozen.previous()
    d = sealed()
    cases = []
    rng = Random(223017)
    for i,rec in enumerate(f.m.source(root)):
        name = f'{i}/clean'
        answers,faults,snap = frozen.replay(f.m.incoming(rec),i,'clean',model,prior.decode(old[name]))
        check(frozen.pack(answers,faults)==d['jobs'][name])
        for _,l,r,_ in prior.groups(prior.reference(rec))[0]:
            order = [l,r]
            rng.shuffle(order)
            u,v = [snap[j] for j in order]
            check(u[0]==v[0])
            cases.append(((i,*order),u[0],(u[1],v[1]),(u[2],v[2])))
    check(len(cases)==524)
    rng.shuffle(cases)
    return cases


def contents(size):
    return bytes(range(256))*(size//256)


def producer(commands,out):
    blocks = {size:contents(size) for size in SIZES}
    commands.send(True)
    while True:
        task = commands.recv()
        if task is None:
            return
        token,size,enabled = task
        work = now()
        body = zlib.compress(blocks[size])
        ready = now()
        out.send((token,size,enabled,work,ready,body))


def receiver(source,predictions,feedback):
    bins = Counter()
    feedback.send(True)
    while True:
        data = source.recv()
        if data is None:
            feedback.send(dict(bins))
            return
        arrival = now()
        token,size,enabled,work,ready,body = data
        poll = now()
        got = enabled and predictions.poll(0)
        receipt = 0
        result = (UNKNOWN,UNKNOWN)
        if got:
            key,answers = predictions.recv()
            receipt = now()
            check(key==token)
            if receipt-token[1]<GAP:
                result = answers
        # The only decision point. No wait for prediction or scoring labels.
        selected = tuple((j,cut,m) for j,ans in enumerate(result) for cut,m in enumerate(ans))
        choice = now()
        if choice-token[1]>=GAP:
            selected = tuple((j,cut,63) for j,cut,_ in selected)
        use = now()
        for key in selected:
            bins[key] += len(body)
        end = now()
        raw = zlib.decompress(body)
        check(raw==contents(size) and sum(raw)==size//256*32640)
        # Drain only after use. This result can never serve the next pair.
        if enabled and not got:
            key,_ = predictions.recv()
            receipt = now()
            check(key==token)
        feedback.send((token,(work,ready,arrival,poll,receipt,choice,use,end),
                       got,len(body),tuple(k[2] for k in selected)))


def cold(model):
    signature.cache_clear()
    describe.cache_clear()
    model.model.phase.cache_clear()


def resolve(request,primary,second,when,state):
    if (primary!=second or primary.request!=request or not 0<=primary.available<=when
            or primary.job not in state):
        return None
    return state[primary.job]


def run(cases,model):
    ctx = mp.get_context('spawn')
    commands,service = ctx.Pipe()
    source,out = ctx.Pipe(False)
    predictions,send = ctx.Pipe(False)
    feedback,back = ctx.Pipe(False)
    procs = (ctx.Process(target=producer,args=(service,out),daemon=True),
             ctx.Process(target=receiver,args=(source,predictions,back),daemon=True))
    for p in procs:
        p.start()
    service.close()
    predictions.close()
    source.close()
    back.close()
    records = []
    bins = Counter()
    check(commands.poll(60) and commands.recv() and feedback.poll(60) and feedback.recv())
    for i,(ident,op,hist,ages) in enumerate(cases):
        actors = (Task('s','left',i+1),Task('s','right',i+1))
        state = dict(zip(actors,hist,strict=True))
        sizes = SIZES[::-1] if i%2 else SIZES
        per_size = {}
        for j,size in enumerate(sizes):
            timing = {}
            estimates = {}
            for arm in ORDERS[(i+j)%len(ORDERS)]:
                cold(model)
                prepared = None
                duration = 0
                if arm=='prepared':
                    begin = now()
                    prepared = {k:model.prepare(h,3) for k,h in state.items()}
                    duration = now()-begin
                start = now()
                token = (len(records)*6+3*j+WAYS.index(arm),start)
                commands.send((token,size,arm!='control'))
                issue = 0
                if arm!='control':
                    resolved = []
                    for job in actors:
                        req = str(token[0])+job.task
                        first = Receipt(req,job,start)
                        second = Receipt(req,job,start)
                        ref = resolve(req,first,second,now(),state if prepared is None else prepared)
                        resolved.append(UNKNOWN if ref is None else
                                        model.infer(ref,*op) if prepared is None else ref[op])
                    estimates[arm] = tuple(resolved)
                    issue = now()
                    send.send((token,estimates[arm]))
                check(feedback.poll(30))
                request,times,got,n,used = feedback.recv()
                check(request==token)
                for k,mask in enumerate(used):
                    bins[k//2,k%2,mask] += n
                timing[arm] = (duration,issue-start if issue else 0,
                               tuple(t-start if t else 0 for t in times),got,n,used)
            check(estimates['direct']==estimates['prepared'])
            per_size[str(size)] = timing
        # Masked diagnostic controls use the same current operation.
        check(all(model.infer(h,*op)==est for h,est in zip(hist,estimates['direct'],strict=True)))
        duplicated = [model.infer(hist[0],*op) for _ in actors]
        faulty = {}
        for case in ('one','both','missing'):
            views = []
            for n,job in enumerate(actors):
                correct = Receipt(job.task,job,1)
                other = Receipt(job.task,actors[1-n],1)
                second = other if case=='both' else correct
                ref = resolve(job.task,None if case=='missing' else other,second,1,state)
                views.append(model.infer(ref,*op))
            faulty[case] = views
        records.append(dict(index=ident,ages=ages,estimates=estimates['direct'],
                            duplicated=duplicated,faulty=faulty,sizes=per_size))
    commands.send(None)
    out.send(None)
    check(feedback.poll(30) and feedback.recv()==dict(bins))
    for p in procs:
        p.join(30)
        check(p.exitcode==0)
    for link in (commands,out,send,feedback):
        link.close()
    return dict(rows=records,bins=sorted([*k,v] for k,v in bins.items()),times=list(STAMPS),
                pins=pins(),common_clock='perf_counter_ns',corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 and not DATA.exists())
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    result = run(pairs(Path(sys.argv[1]),model),model)
    print(verify_or_write(DATA,result,True))
