"""Two local workers. An entry channel is observed independently of assignment fields."""
from collections import Counter
from itertools import groupby
import json
import multiprocessing as mp
from multiprocessing.connection import wait
from pathlib import Path
import sys
from time import perf_counter_ns as now
import zlib

import live223 as t
from live223 import HERE, a, check, f, verify_or_write, TaskModel, Task, GAP
from phase_request_task_sources import Attribution, Observation, UNKNOWN

DATA = HERE/'workers223.json'
MODES = ('claims','route')
COLUMNS = ('start','sent','observed','issue','ready','poll','receipt','choice','use','end')


def pins():
    paths = (Path(__file__),HERE/'PLAN223B.md',a.LAB/'phase_request_task_sources.py')
    return dict(base=t.pins(),added={x.name:a.c.digest(x) for x in paths})


def schedule(rows,faults):
    # The driver constructs the two projected sources, independent of labels.
    # An unrecognized new alias is never exposed to the estimator before close.
    live,svc = {},{}
    n = 0
    for at,part in groupby(rows,lambda z:z[0]):
        old = set(live)
        group = []
        for _,(token,before,(service,path),verb),(after,status) in part:
            visible = before in old or not old
            owner = live.pop(before,len(live))
            check(owner in (0,1) and after not in live)
            live[after] = owner
            fault = n in faults
            check(not fault or (visible and len(live)==2))
            group.append((str(n),owner,visible,fault,(verb,svc.setdefault(service,len(svc)),
                                                  f.handler(verb,path)),status))
            n += 1
        yield at,group


def worker(commands,notify,result):
    raw = bytes(range(256))*16
    bins = Counter()
    commands.send(True)
    while True:
        task = commands.recv()
        if task is None:
            commands.send(dict(bins))
            return
        start = now()
        token, = task
        sent = now()
        notify.send(token)
        body = zlib.compress(raw)
        ready = now()
        poll = now()
        available = result.poll(0)
        pair = UNKNOWN
        if available:
            ident,prediction = result.recv()
            receipt = now()
            check(ident==token)
            if receipt-start<GAP:
                pair = prediction
        choice = now()
        if choice-start>=GAP:
            pair = UNKNOWN
        use = now()
        for k,mask in enumerate(pair):
            bins[k,mask] += len(body)
        end = now()
        check(zlib.decompress(body)==raw)
        if not available:
            ident,_ = result.recv()
            receipt = now()
            check(ident==token)
        commands.send((token,available,pair,len(body),
                       (start,sent,ready,poll,receipt,choice,use,end)))


def execute(channels,track,at,group,mode,run):
    table,pending,logs = {},{},{}
    closing = []
    # The experiment driver chooses actual destinations. The observer sees
    # only a claimed assignment and the pipe used for intake, never the map.
    for req,owner,visible,fault,op,status in group:
        claim = owner^int(fault and mode=='claims')
        destination = owner^int(fault and mode=='route')
        token = (run,mode,req)
        table[token] = (op,claim,visible)
        closing.append((req,claim,status))
        channels[destination][0].send((token,))
    for _ in group:
        ready = wait([r for _,r,_ in channels],timeout=30)
        check(ready)
        pipe = ready[0]
        channel = next(i for i,(_,rx,_) in enumerate(channels) if rx is pipe)
        token = pipe.recv()
        observed = now()
        op,claim,visible = table.pop(token)
        req = token[2]
        jobs = (Task('s',str(claim),run+1),Task('s',str(channel),run+1))
        guesses = track.begin(at,Observation(req,*op,*(jobs if visible else (None,None))))
        issue = now()
        channels[channel][2].send((token,guesses.endpoint))
        pending[req] = channel,guesses,observed,issue,jobs
    check(not table)
    for i,(command,_,_) in enumerate(channels):
        count = sum(x[0]==i for x in pending.values())
        for _ in range(count):
            check(command.poll(30))
            token,got,pair,n,times = command.recv()
            req = token[2]
            channel,answers,observed,issue,_ = pending[req]
            check(token==(run,mode,req) and channel==i and req not in logs)
            absolute = (*times[:2],observed,issue,*times[2:])
            logs[req] = (channel,answers,got,pair,n,tuple(x-times[0] for x in absolute))
    check(track.close(tuple((req,*pending[req][4],code) for req,claim,code in closing)))
    return [logs[req] for req,_,_ in closing]


def run(root):
    stamp = pins()
    model = TaskModel(json.loads(f.MODEL.read_bytes()))
    d = t.sealed()
    ctx = mp.get_context('spawn')
    channels,procs = [],[]
    for i in range(2):
        command,other = ctx.Pipe()
        recv,send = ctx.Pipe(False)
        incoming,out = ctx.Pipe(False)
        proc = ctx.Process(target=worker,args=(other,send,incoming),daemon=True)
        proc.start()
        other.close()
        send.close()
        incoming.close()
        check(command.poll(60) and command.recv())
        channels.append((command,recv,out))
        procs.append(proc)
    records = {}
    bins = [Counter(),Counter()]
    for i,rec in enumerate(f.m.source(root)):
        tasks = tuple(Task('s',str(j),i+1) for j in range(2))
        faults = set(d['jobs'][f'{i}/clean']['faults'])
        rows = f.m.incoming(rec)
        for mode in (MODES[::-1] if i%2 else MODES):
            track = Attribution(model,tasks)
            log = []
            for at,group in schedule(rows,faults):
                log.extend(execute(channels,track,at,group,mode,i))
            check(len(log)==len(rows))
            for channel,_,_,pair,n,_ in log:
                for k,mask in enumerate(pair):
                    bins[channel][k,mask] += n
            records[f'{i}/{mode}'] = log
    for j,(command,recv,send) in enumerate(channels):
        command.send(None)
        check(command.poll(30) and command.recv()==dict(bins[j]))
        procs[j].join(30)
        check(procs[j].exitcode==0)
        for pipe in (command,recv,send):
            pipe.close()
    check(pins()==stamp)
    return dict(records=records,bins=[sorted([*k,v] for k,v in b.items()) for b in bins],
                columns=list(COLUMNS),pins=stamp,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 and not DATA.exists())
    print(verify_or_write(DATA,run(Path(sys.argv[1])),True))
